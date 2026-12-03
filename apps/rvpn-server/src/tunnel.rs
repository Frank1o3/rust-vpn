use anyhow::{Context, Result, bail};
use rvpn_config::{CertificateAuthorityConfig, PeerIdentity, ServerConfig};
use rvpn_core::SessionId;
use rvpn_crypto::{AEAD_TAG_LEN, OBFUSCATION_OVERHEAD, ObfuscationKey};
use rvpn_interface::{DEFAULT_MTU, DeviceMode, InterfaceError, VirtualInterface};
use rvpn_protocol::{HEADER_LEN, HandshakeMessage, MtuProbe, Packet, PacketKind};
use rvpn_routing::{
    DropReason, Links, Router, Verdict,
    packet::{ethernet_payload_ip, packet_destination, packet_source, prepare_forward},
};
use rvpn_transport::{MtuProbeCandidate, OutboundQueue, SendOptions, TransportError, UdpTransport};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::{
    sync::watch,
    time::{Instant, interval, sleep},
};

use crate::dns_reload::DnsReloader;
use crate::firewall::ForwardingGuard;
use crate::handshake::{
    CookieChallengeLimiter, begin_initial, begin_rekey, challenge_or_admit, finish_pending,
    maybe_send_rekey, per_source_pending_limit, retransmit_pending,
};
use crate::state::{ActivePeer, PendingHandshakes, close_all};
use crate::usage_history::UsageHistory;

const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 50;

fn wrap(encoded: bytes::Bytes, obfuscation: Option<&ObfuscationKey>) -> Result<bytes::Bytes> {
    Ok(match obfuscation {
        Some(key) => key.wrap(&encoded)?,
        None => encoded,
    })
}

fn seal_mtu_probe(
    peer: &mut ActivePeer,
    kind: PacketKind,
    candidate: MtuProbeCandidate,
    obfuscation: Option<&ObfuscationKey>,
) -> Result<bytes::Bytes> {
    let wrapper_base = if obfuscation.is_some() { 13 } else { 0 };
    let plaintext_size = candidate
        .datagram_size
        .checked_sub(HEADER_LEN + AEAD_TAG_LEN + wrapper_base)
        .context("MTU probe target is smaller than protocol overhead")?;
    if plaintext_size < MtuProbe::ENCODED_LEN {
        bail!("MTU probe target cannot hold its control payload");
    }
    let mut plaintext = vec![0; plaintext_size];
    let probe = MtuProbe {
        nonce: candidate.nonce,
        datagram_size: u16::try_from(candidate.datagram_size)
            .context("MTU probe candidate exceeds the protocol field")?,
    };
    plaintext[..MtuProbe::ENCODED_LEN].copy_from_slice(&probe.encode());
    let encoded = peer.session.seal(kind, &plaintext)?.encode();
    let wire = match obfuscation {
        Some(key) => key.wrap_to_size(&encoded, candidate.datagram_size)?,
        None => encoded,
    };
    if wire.len() != candidate.datagram_size {
        bail!("MTU probe did not reach its target datagram size");
    }
    Ok(wire)
}

fn peer_queue_key(peer: &ActivePeer) -> [u8; 16] {
    let mut first = std::collections::hash_map::DefaultHasher::new();
    peer.identity.name.hash(&mut first);
    peer.identity.allowed_ips.hash(&mut first);
    let mut second = std::collections::hash_map::DefaultHasher::new();
    1_u8.hash(&mut second);
    peer.identity.name.hash(&mut second);
    peer.identity.allowed_ips.hash(&mut second);
    let mut key = [0_u8; 16];
    key[..8].copy_from_slice(&first.finish().to_be_bytes());
    key[8..].copy_from_slice(&second.finish().to_be_bytes());
    key
}

async fn update_server_tunnel_mtu(
    tun: Option<&VirtualInterface>,
    tap: Option<&VirtualInterface>,
    active: &HashMap<SessionId, ActivePeer>,
    initial_wire_mtu: usize,
    wire_overhead: usize,
    maximum_inner_mtu: u16,
) {
    let confirmed_wire_mtu = active
        .values()
        .map(|peer| peer.tx_mtu.effective_mtu())
        .min()
        .unwrap_or(initial_wire_mtu);
    let inner_mtu = confirmed_wire_mtu
        .saturating_sub(wire_overhead)
        .clamp(576, usize::from(maximum_inner_mtu)) as u16;
    for device in tun.into_iter().chain(tap) {
        if device.mtu() != inner_mtu
            && let Err(error) = device.set_mtu(inner_mtu).await
        {
            tracing::warn!(interface = %device.name(), mtu = inner_mtu, %error, "could not update server tunnel MTU");
        }
    }
}

async fn send_wire(
    transport: &UdpTransport,
    peer: SocketAddr,
    wire: bytes::Bytes,
) -> Result<usize, TransportError> {
    match transport.send_to(peer, wire, SendOptions::default()).await {
        Ok(n) => Ok(n),
        Err(e @ TransportError::PathMtuExceeded { .. }) => {
            transport.report_path_failure();
            Err(e)
        }
        Err(e) => Err(e),
    }
}

fn seal_and_queue(
    peer: &mut ActivePeer,
    kind: PacketKind,
    plaintext: &[u8],
    obfuscation: Option<&ObfuscationKey>,
    outbound: &OutboundQueue,
    transport: &UdpTransport,
) -> Option<usize> {
    let packet = match peer.session.seal(kind, plaintext) {
        Ok(packet) => packet,
        Err(error) => {
            tracing::warn!(peer = %peer.identity.name, %error, "failed to seal packet; dropping it");
            return None;
        }
    };
    let wire = match wrap(packet.encode(), obfuscation) {
        Ok(wire) => wire,
        Err(error) => {
            tracing::warn!(peer = %peer.identity.name, %error, "failed to obfuscate packet; dropping it");
            return None;
        }
    };
    let wire_bytes = wire.len();
    if wire_bytes > peer.tx_mtu.effective_mtu() {
        peer.stats.record_drop();
        tracing::debug!(peer = %peer.identity.name, wire_bytes, mtu = peer.tx_mtu.effective_mtu(), "dropping packet above this peer's confirmed send MTU");
        return None;
    }
    if let Err(error) = outbound.try_enqueue_for_peer(peer_queue_key(peer), peer.endpoint, wire) {
        transport.record_dropped_backpressure();
        if matches!(kind, PacketKind::Data | PacketKind::DataTap) {
            peer.stats.record_tx_queue_drop();
        }
        tracing::debug!(peer = %peer.identity.name, %error, "outbound queue full; dropping packet");
        return None;
    }
    Some(wire_bytes)
}

async fn maybe_rekey(
    transport: &UdpTransport,
    obfuscation: Option<&ObfuscationKey>,
    peer: &mut ActivePeer,
    packet_limit: u64,
    time_limit: Option<Duration>,
) {
    if let Err(error) =
        maybe_send_rekey(transport, obfuscation, peer, packet_limit, time_limit).await
    {
        tracing::warn!(peer = %peer.identity.name, %error, "could not send rekey request");
    }
}

async fn inject(device: &VirtualInterface, frame: &[u8], peer: &str) {
    if let Err(error) = device.send(frame).await {
        match error {
            InterfaceError::PacketTooLarge { .. }
            | InterfaceError::InvalidIpPacket
            | InterfaceError::InvalidEthernetFrame => {
                tracing::debug!(%peer, %error, "dropping packet the local interface rejected");
            }
            other => tracing::warn!(%peer, error = %other, "failed to write packet to interface"),
        }
    }
}

/// Registers every active session the router does not know about yet.
///
/// Rekeys reuse the session id, so an already-registered session is left
/// alone; re-registering would throw away the MAC addresses it has learned.
fn register_new_peers(router: &mut Router, active: &HashMap<SessionId, ActivePeer>) {
    for (id, peer) in active {
        if !router.contains(*id) {
            router.register(
                *id,
                peer.identity.name.clone(),
                peer.identity.allowed_ips.clone(),
            );
            tracing::debug!(peer = %peer.identity.name, session_id = ?id, "registered peer with router");
        }
    }
}

fn links_for_config(config: &ServerConfig) -> Links {
    let edges = config.links.iter().flat_map(|link| {
        let symmetric = link.between.iter().enumerate().flat_map(|(index, a)| {
            link.between[index + 1..]
                .iter()
                .flat_map(move |b| [(a.clone(), b.clone()), (b.clone(), a.clone())])
        });
        let directed = link.transmitters.iter().flat_map(|transmitter| {
            link.receivers
                .iter()
                .map(move |receiver| (transmitter.clone(), receiver.clone()))
        });
        symmetric.chain(directed)
    });
    Links::from_directed_pairs(edges)
}

fn config_projection<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).context("serializing configuration for reload comparison")
}

struct ReloadContext<'a> {
    path: &'a Path,
    config: &'a mut ServerConfig,
    identities: &'a mut Vec<PeerIdentity>,
    certificate_authority: &'a mut Option<CertificateAuthorityConfig>,
    active: &'a mut HashMap<SessionId, ActivePeer>,
    pending: &'a mut PendingHandshakes,
    router: &'a mut Router,
    per_source_limit: &'a mut usize,
    outbound: &'a OutboundQueue,
    transport: &'a UdpTransport,
    obfuscation: Option<&'a ObfuscationKey>,
    dns_reloader: &'a DnsReloader,
}

async fn reload_config(context: ReloadContext<'_>) -> Result<bool> {
    let ReloadContext {
        path,
        config,
        identities,
        certificate_authority,
        active,
        pending,
        router,
        per_source_limit,
        outbound,
        transport,
        obfuscation,
        dns_reloader,
    } = context;
    let text = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("reading reloaded configuration {}", path.display()))?;
    let candidate = ServerConfig::from_toml(&text)?;
    let static_current = config_projection(&(
        config.bind,
        &config.interface,
        &config.handshake,
        &config.rekey,
        &config.forwarding,
        &config.liveness,
        &config.obfuscation_key,
        &config.usage_history,
    ))?;
    let static_candidate = config_projection(&(
        candidate.bind,
        &candidate.interface,
        &candidate.handshake,
        &candidate.rekey,
        &candidate.forwarding,
        &candidate.liveness,
        &candidate.obfuscation_key,
        &candidate.usage_history,
    ))?;
    if static_current != static_candidate {
        bail!(
            "reload changed startup-only settings (bind, interface, forwarding, handshake, rekey, liveness, obfuscation, or usage-history storage); restart the server to apply them"
        );
    }

    let current_peers = config_projection(&(&config.peers, &config.certificate_authority))?;
    let next_peers = config_projection(&(&candidate.peers, &candidate.certificate_authority))?;
    let auth_changed = current_peers != next_peers;
    let links_changed = config_projection(&config.links)? != config_projection(&candidate.links)?;
    let dns_changed = config.dns != candidate.dns;
    let limits_changed = config.limits != candidate.limits;
    if !auth_changed && !links_changed && !dns_changed && !limits_changed {
        return Ok(false);
    }

    let next_identities = candidate.peer_identities()?;
    if dns_changed {
        dns_reloader.replace(candidate.dns.clone()).await?;
    }
    if auth_changed {
        close_all(transport, active, obfuscation).await;
        for session_id in active.keys().copied().collect::<Vec<_>>() {
            router.unregister(session_id);
        }
        active.clear();
        *pending = PendingHandshakes::default();
        tracing::info!("peer authentication configuration changed; active sessions were closed");
    }
    if links_changed {
        router.replace_links(links_for_config(&candidate));
    }
    if limits_changed {
        let tx_rate = candidate.limits.tx_mib_per_sec.saturating_mul(1024 * 1024);
        let rx_rate = candidate.limits.rx_mib_per_sec.saturating_mul(1024 * 1024);
        outbound.set_rate_bytes_per_sec(tx_rate);
        for peer in active.values_mut() {
            peer.rx_limiter = crate::state::PeerRateLimiter::new(rx_rate);
        }
    }

    *identities = next_identities;
    *certificate_authority = candidate.certificate_authority.clone();
    *per_source_limit = per_source_pending_limit(identities, certificate_authority.as_ref());
    *config = candidate;
    Ok(true)
}

fn log_drop(peer: &str, kind: PacketKind, payload: &[u8], reason: DropReason) {
    match reason {
        DropReason::SourceNotAllowed => {
            let source = if kind == PacketKind::DataTap {
                ethernet_payload_ip(payload, false)
            } else {
                packet_source(payload)
            };
            tracing::warn!(%peer, ?source, "discarding packet with unauthorized source address");
        }
        DropReason::MacConflict | DropReason::InvalidSourceMac | DropReason::TooManyMacs => {
            tracing::warn!(%peer, reason = reason.as_str(), "discarding suspicious Ethernet frame");
        }
        _ => tracing::debug!(%peer, reason = reason.as_str(), "dropping packet"),
    }
}

/// Everything needed to put a decrypted packet on the wire or a local device.
struct DataPlane<'a> {
    transport: &'a UdpTransport,
    obfuscation: Option<&'a ObfuscationKey>,
    outbound: &'a OutboundQueue,
    tun: Option<&'a VirtualInterface>,
    tap: Option<&'a VirtualInterface>,
    rekey_packet_limit: u64,
    rekey_time_limit: Option<Duration>,
}

impl DataPlane<'_> {
    async fn send_to(
        &self,
        active: &mut HashMap<SessionId, ActivePeer>,
        session_id: SessionId,
        kind: PacketKind,
        payload: &[u8],
    ) {
        let Some(peer) = active.get_mut(&session_id) else {
            tracing::debug!(
                ?session_id,
                "routing target is no longer active; dropping packet"
            );
            return;
        };
        maybe_rekey(
            self.transport,
            self.obfuscation,
            peer,
            self.rekey_packet_limit,
            self.rekey_time_limit,
        )
        .await;
        if let Some(wire_bytes) = seal_and_queue(
            peer,
            kind,
            payload,
            self.obfuscation,
            self.outbound,
            self.transport,
        ) {
            peer.stats.record_tx(payload.len(), wire_bytes);
        }
    }

    async fn inject_ip(&self, packet: &[u8], peer: &str) {
        match self.tun {
            Some(device) => inject(device, packet, peer).await,
            None => {
                tracing::debug!(%peer, "no TUN device; dropping IP packet addressed to the server")
            }
        }
    }

    async fn inject_frame(&self, frame: &[u8], peer: &str) {
        if let Some(device) = self.tap.or(self.tun) {
            inject(device, frame, peer).await;
        }
    }
}

/// Routes one authenticated, decrypted packet from `session_id`: to other
/// peers this peer is linked with, to the server's own device, or nowhere.
async fn route_inbound(
    plane: &DataPlane<'_>,
    router: &mut Router,
    active: &mut HashMap<SessionId, ActivePeer>,
    session_id: SessionId,
    kind: PacketKind,
    payload: &[u8],
    wire_bytes: usize,
) {
    let verdict = if kind == PacketKind::DataTap {
        router.route_frame(session_id, payload)
    } else {
        router.route_ip(session_id, payload)
    };
    let peer_name = router.name(session_id).unwrap_or("unknown");

    let delivery = match verdict {
        Verdict::Forward(delivery) => delivery,
        Verdict::Drop(reason) => {
            if let Some(peer) = active.get_mut(&session_id) {
                peer.stats.record_drop();
            }
            log_drop(peer_name, kind, payload, reason);
            return;
        }
    };

    if let Some(peer) = active.get_mut(&session_id)
        && !peer.rx_limiter.allow(payload.len())
    {
        peer.stats.record_rx_limited_drop();
        tracing::debug!(peer = %peer.identity.name, bytes = payload.len(), "inbound peer rate limit exceeded");
        return;
    }

    if let Some(peer) = active.get_mut(&session_id) {
        peer.stats.record_rx(payload.len(), wire_bytes);
    }

    for target in delivery.peers {
        if kind == PacketKind::DataTap {
            plane
                .send_to(active, target, PacketKind::DataTap, payload)
                .await;
        } else {
            // Layer 3 forwarding: this hop consumes one TTL / hop limit.
            let Some(forwarded) = prepare_forward(payload) else {
                tracing::debug!(peer = %peer_name, "TTL expired while forwarding peer-to-peer; dropping");
                continue;
            };
            plane
                .send_to(active, target, PacketKind::Data, &forwarded)
                .await;
        }
    }

    if delivery.local {
        if kind == PacketKind::DataTap {
            plane.inject_frame(payload, peer_name).await;
        } else {
            plane.inject_ip(payload, peer_name).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_server_loop(
    transport: UdpTransport,
    config_path: std::path::PathBuf,
    mut config: ServerConfig,
    mut identities: Vec<PeerIdentity>,
    mut certificate_authority: Option<CertificateAuthorityConfig>,
    obfuscation: Option<ObfuscationKey>,
    cookie_key: rvpn_crypto::CookieKey,
    tun: Option<VirtualInterface>,
    tap: Option<VirtualInterface>,
    mut forwarding: ForwardingGuard,
    mut usage_history: Option<UsageHistory>,
    dns_reloader: DnsReloader,
    mut shutdown_signal: impl std::future::Future<Output = Result<()>> + Unpin,
) -> Result<()> {
    let obfuscation = obfuscation.as_ref();
    let mut active: HashMap<SessionId, ActivePeer> = HashMap::new();
    let mut cookie_limiter = CookieChallengeLimiter::default();
    let mut pending: PendingHandshakes = PendingHandshakes::new();
    let mut per_source_pending_limit =
        per_source_pending_limit(&identities, certificate_authority.as_ref());
    let mut router = Router::new(links_for_config(&config));
    if config.links.is_empty() {
        tracing::info!("no [[links]] configured; peers cannot reach each other");
    } else {
        tracing::info!(groups = config.links.len(), "peer-to-peer links loaded");
    }
    let mut retry_sleep = Box::pin(sleep(rvpn_config::jittered_retry_interval(
        config.handshake.retry_interval_ms,
        config.handshake.retry_jitter_ms,
    )));
    let keepalive = transport.keepalive();
    let tx_rate_bytes_per_sec = config.limits.tx_mib_per_sec.saturating_mul(1024 * 1024);
    let rx_rate_bytes_per_sec = config.limits.rx_mib_per_sec.saturating_mul(1024 * 1024);
    let (outbound, mut outbound_rx) = OutboundQueue::new_with_rate(1024, tx_rate_bytes_per_sec);
    let mut sweep = interval(Duration::from_secs(10));
    let mut mtu_probe_tick = interval(Duration::from_secs(1));
    let mut stats_log = interval(Duration::from_secs(60));
    let mut status_tick = interval(Duration::from_secs(1));
    let mut usage_tick = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(60),
        Duration::from_secs(60),
    );
    let (status_tx, status_rx) = watch::channel(String::from(
        "STATUS\tname\tconnected\trx_packets\trx_payload_bytes\trx_wire_bytes\ttx_packets\ttx_payload_bytes\ttx_wire_bytes\trx_mib_per_sec\ttx_mib_per_sec\trx_limit_mib_per_sec\ttx_limit_mib_per_sec\trx_limited_drops\ttx_queue_drops\tdropped_packets\trekeys\tkey_phase\tlast_activity_secs\tavg_queue_delay_ms\tmax_queue_delay_ms\n",
    ));
    #[cfg(unix)]
    let portal_status_rx = status_rx.clone();
    let status_task = tokio::spawn(async move {
        if let Err(error) = crate::status::serve(status_rx).await {
            tracing::error!(%error, "server status socket failed");
        }
    });
    #[cfg(unix)]
    let portal_task = tokio::spawn(async move {
        if let Err(error) = crate::portal::serve(portal_status_rx).await {
            tracing::error!(%error, "server metrics portal failed");
        }
    });
    let mut previous_status: HashMap<SessionId, (Instant, u64, u64)> = HashMap::new();
    let idle_timeout = config.liveness.timeout();
    let frame_overhead = match config.interface.mode() {
        DeviceMode::Tun => 0,
        DeviceMode::Tap | DeviceMode::Both => 18,
    };
    let wire_overhead = frame_overhead
        + HEADER_LEN
        + AEAD_TAG_LEN
        + if obfuscation.is_some() {
            OBFUSCATION_OVERHEAD
        } else {
            0
        };
    let initial_wire_mtu = transport
        .config()
        .initial_datagram_size
        .unwrap_or(transport.effective_mtu());
    let maximum_inner_mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU).min(
        u16::try_from(
            transport
                .config()
                .max_datagram_size
                .saturating_sub(wire_overhead),
        )
        .unwrap_or(u16::MAX),
    );
    let rekey_grace_period = config.rekey.grace_period();
    let mut recv_errors = 0u32;
    #[cfg(unix)]
    let mut reload_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    let result: Result<()> = async {
        let plane = DataPlane {
            transport: &transport,
            obfuscation,
            outbound: &outbound,
            tun: tun.as_ref(),
            tap: tap.as_ref(),
            rekey_packet_limit: config.rekey.packet_limit,
            rekey_time_limit: config.rekey.time_limit(),
        };

        loop {
            tokio::select! {
                signal = &mut shutdown_signal => {
                    signal?;
                    return Ok(());
                }
                _ = async {
                    #[cfg(unix)]
                    { reload_signal.recv().await; }
                    #[cfg(not(unix))]
                    { std::future::pending::<()>().await; }
                } => {
                    match reload_config(ReloadContext {
                        path: &config_path,
                        config: &mut config,
                        identities: &mut identities,
                        certificate_authority: &mut certificate_authority,
                        active: &mut active,
                        pending: &mut pending,
                        router: &mut router,
                        per_source_limit: &mut per_source_pending_limit,
                        outbound: &outbound,
                        transport: &transport,
                        obfuscation,
                        dns_reloader: &dns_reloader,
                    }).await {
                        Ok(true) => tracing::info!("server configuration reloaded"),
                        Ok(false) => tracing::debug!("configuration reload found no changes"),
                        Err(error) => tracing::error!(%error, "server configuration reload rejected"),
                    }
                }
                () = &mut retry_sleep => {
                    if let Err(error) = retransmit_pending(&transport, obfuscation, &mut pending, &config.handshake).await {
                        tracing::warn!(%error, "handshake retransmission failed");
                    }
                    retry_sleep.as_mut().reset(Instant::now() + rvpn_config::jittered_retry_interval(
                        config.handshake.retry_interval_ms,
                        config.handshake.retry_jitter_ms,
                    ));
                }
                _ = sweep.tick() => {
                    if let Some(timeout) = idle_timeout {
                        let stale: Vec<SessionId> = active
                            .iter()
                            .filter(|(_, peer)| peer.last_rx.elapsed() > timeout)
                            .map(|(id, _)| *id)
                            .collect();
                        for id in stale {
                            if let Some(peer) = active.remove(&id) {
                                tracing::info!(peer = %peer.identity.name, session_id = ?id, idle_secs = timeout.as_secs(), "peer timed out; dropping session");
                            }
                            router.unregister(id);
                        }
                    }
                }
                _ = mtu_probe_tick.tick() => {
                    for peer in active.values_mut() {
                        if let Some(candidate) = peer.tx_mtu.begin_probe() {
                            match seal_mtu_probe(peer, PacketKind::MtuProbe, candidate, obfuscation) {
                                Ok(wire) => {
                                    if let Err(error) = transport.send_probe_to(peer.endpoint, wire, SendOptions::default()).await {
                                        peer.tx_mtu.record_failure(candidate.datagram_size);
                                        tracing::debug!(peer = %peer.identity.name, %error, size = candidate.datagram_size, "server MTU growth probe send failed");
                                    }
                                }
                                Err(error) => {
                                    peer.tx_mtu.record_failure(candidate.datagram_size);
                                    tracing::debug!(peer = %peer.identity.name, %error, "could not construct server MTU probe");
                                }
                            }
                        }
                    }
                    update_server_tunnel_mtu(
                        tun.as_ref(),
                        tap.as_ref(),
                        &active,
                        initial_wire_mtu,
                        wire_overhead,
                        maximum_inner_mtu,
                    ).await;
                }
                _ = stats_log.tick() => {
                    for peer in active.values() {
                        tracing::info!(
                            peer = %peer.identity.name,
                            rx_packets = peer.stats.rx_packets,
                            rx_payload_bytes = peer.stats.rx_payload_bytes,
                            rx_wire_bytes = peer.stats.rx_wire_bytes,
                            tx_packets = peer.stats.tx_packets,
                            tx_payload_bytes = peer.stats.tx_payload_bytes,
                            tx_wire_bytes = peer.stats.tx_wire_bytes,
                            dropped_packets = peer.stats.dropped_packets,
                            rekeys = peer.stats.rekeys,
                            last_activity_secs = peer.last_rx.elapsed().as_secs(),
                            "authenticated peer traffic totals"
                        );
                    }
                }
                _ = status_tick.tick() => {
                    let now = Instant::now();
                    let mut snapshot = String::from(
                        "STATUS\tname\tconnected\trx_packets\trx_payload_bytes\trx_wire_bytes\ttx_packets\ttx_payload_bytes\ttx_wire_bytes\trx_mib_per_sec\ttx_mib_per_sec\trx_limit_mib_per_sec\ttx_limit_mib_per_sec\trx_limited_drops\ttx_queue_drops\tdropped_packets\trekeys\tkey_phase\tlast_activity_secs\tavg_queue_delay_ms\tmax_queue_delay_ms\n"
                    );
                    let mut present = std::collections::HashSet::new();
                    for (session_id, peer) in &active {
                        let name = crate::status::field(&peer.identity.name);
                        present.insert(*session_id);
                        let prior = previous_status.insert(
                            *session_id,
                            (now, peer.stats.rx_payload_bytes, peer.stats.tx_payload_bytes),
                        );
                        let (rx_rate, tx_rate) = prior.map_or((0.0, 0.0), |(at, rx, tx)| {
                            let elapsed = now.duration_since(at).as_secs_f64().max(0.001);
                            (
                                peer.stats.rx_payload_bytes.saturating_sub(rx) as f64 / elapsed / 1_048_576.0,
                                peer.stats.tx_payload_bytes.saturating_sub(tx) as f64 / elapsed / 1_048_576.0,
                            )
                        });
                        use std::fmt::Write as _;
                        let _ = writeln!(
                            snapshot,
                            "PEER\t{name}\tconnected\t{}\t{}\t{}\t{}\t{}\t{}\t{rx_rate:.3}\t{tx_rate:.3}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.3}\t{:.3}",
                            peer.stats.rx_packets,
                            peer.stats.rx_payload_bytes,
                            peer.stats.rx_wire_bytes,
                            peer.stats.tx_packets,
                            peer.stats.tx_payload_bytes,
                            peer.stats.tx_wire_bytes,
                            config.limits.rx_mib_per_sec,
                            config.limits.tx_mib_per_sec,
                            peer.stats.rx_limited_drops,
                            peer.stats.tx_queue_drops,
                            peer.stats.dropped_packets,
                            peer.stats.rekeys,
                            peer.session.key_phase(),
                            peer.last_rx.elapsed().as_secs(),
                            if peer.stats.queue_delay_samples == 0 { 0.0 } else {
                                peer.stats.queue_delay_total_micros as f64
                                    / peer.stats.queue_delay_samples as f64 / 1000.0
                            },
                            peer.stats.queue_delay_max_micros as f64 / 1000.0,
                        );
                    }
                    let metrics = transport.metrics_snapshot();
                    use std::fmt::Write as _;
                    let _ = writeln!(
                        snapshot,
                        "TRANSPORT\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        metrics.bytes_sent,
                        metrics.bytes_received,
                        metrics.packets_sent,
                        metrics.packets_received,
                        metrics.packets_dropped_oversized,
                        metrics.packets_dropped_backpressure,
                        metrics.send_errors,
                        metrics.congestion_events,
                        metrics.keepalives_sent,
                        metrics.keepalives_skipped,
                        metrics.mtu_changes,
                    );
                    previous_status.retain(|session_id, _| present.contains(session_id));
                    let _ = status_tx.send(snapshot);
                }
                _ = usage_tick.tick(), if usage_history.is_some() => {
                    if let Some(history) = usage_history.as_mut() {
                        history.record(active.iter());
                        if let Err(error) = history.flush() {
                            tracing::error!(%error, "could not persist peer usage history");
                        }
                    }
                }
                () = keepalive.wait_for_due() => {
                    for peer in active.values_mut() {
                        match peer.session.seal(PacketKind::Keepalive, b"") {
                            Ok(sealed) => {
                                match wrap(sealed.encode(), obfuscation) {
                                    Ok(wire) => {
                                        if let Err(e) = send_wire(&transport, peer.endpoint, wire).await {
                                            tracing::debug!(peer = %peer.identity.name, %e, "keepalive send failed");
                                        }
                                    }
                                    Err(e) => tracing::debug!(peer = %peer.identity.name, %e, "keepalive wrap failed"),
                                }
                            }
                            Err(e) => tracing::debug!(peer = %peer.identity.name, %e, "keepalive seal failed"),
                        }
                    }
                    keepalive.record_keepalive_sent();
                }
                queued = outbound_rx.recv() => {
                    if let Some(datagram) = queued {
                        let wire_len = datagram.payload.len();
                        let result = if let Some(key) = datagram.peer_key
                            && let Some(peer) = active.values_mut().find(|peer| peer_queue_key(peer) == key)
                        {
                            peer.stats.record_queue_delay(datagram.queue_delay);
                            let result = transport.send_to_limited(
                                datagram.peer,
                                datagram.payload,
                                SendOptions::default(),
                                peer.tx_mtu.effective_mtu(),
                            ).await;
                            if matches!(&result, Err(TransportError::PathMtuExceeded { .. })) {
                                peer.tx_mtu.record_failure(wire_len);
                            }
                            result.map(|_| ())
                        } else {
                            send_wire(&transport, datagram.peer, datagram.payload).await.map(|_| ())
                        };
                        if let Err(e) = result {
                            tracing::debug!(%e, "queued datagram send failed");
                        }
                    }
                }
                outbound_tun = async {
                    if let Some(t) = &tun {
                        t.recv().await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    let outbound_pkt = match outbound_tun {
                        Ok(packet) => packet,
                        Err(InterfaceError::Io(error)) => return Err(anyhow::Error::from(error)),
                        Err(error) => {
                            tracing::debug!(%error, "ignoring invalid packet read from TUN");
                            continue;
                        }
                    };
                    match router.route_from_local_ip(&outbound_pkt) {
                        Some(target) => {
                            plane.send_to(&mut active, target, PacketKind::Data, &outbound_pkt).await;
                        }
                        None => {
                            tracing::debug!(destination = ?packet_destination(&outbound_pkt), "no RVPN peer owns outbound TUN destination");
                        }
                    }
                }
                outbound_tap = async {
                    if let Some(t) = &tap {
                        t.recv().await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    let outbound_frame = match outbound_tap {
                        Ok(frame) => frame,
                        Err(InterfaceError::Io(error)) => return Err(anyhow::Error::from(error)),
                        Err(error) => {
                            tracing::debug!(%error, "ignoring invalid frame read from TAP");
                            continue;
                        }
                    };
                    for target in router.route_from_local_frame(&outbound_frame) {
                        plane.send_to(&mut active, target, PacketKind::DataTap, &outbound_frame).await;
                    }
                }

                datagram = transport.receive() => {
                    let datagram = match datagram {
                        Ok(datagram) => {
                            recv_errors = 0;
                            datagram
                        }
                        Err(error) => {
                            recv_errors += 1;
                            if recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                                return Err(anyhow::Error::from(error));
                            }
                            tracing::warn!(%error, recv_errors, "UDP receive failed; retrying");
                            sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let wire_bytes = datagram.payload.len();
                    let payload = match obfuscation {
                        Some(key) => match key.unwrap(&datagram.payload) {
                            Ok(payload) => payload,
                            Err(error) => {
                                tracing::warn!(%error, "discarding malformed obfuscated datagram");
                                continue;
                            }
                        },
                        None => datagram.payload,
                    };
                    let packet = match Packet::decode(payload) {
                        Ok(packet) => packet,
                        Err(error) => {
                            tracing::warn!(%error, "discarding malformed RVPN packet");
                            continue;
                        }
                    };
                    match packet.header.kind {
                        PacketKind::Handshake if packet.header.sequence == 0 && packet.header.session_id == SessionId::ZERO => {
                            if let Ok(initiation @ HandshakeMessage::Initiation { .. }) = HandshakeMessage::decode(packet.payload) {
                                match challenge_or_admit(&transport, &cookie_key, obfuscation, datagram.peer, &initiation, &mut cookie_limiter).await {
                                    Ok(true) => {
                                        if let Err(error) = begin_initial(&transport, &identities, certificate_authority.as_ref(), obfuscation, &mut pending, datagram.peer, initiation, per_source_pending_limit).await {
                                            tracing::warn!(%error, peer = %datagram.peer, "could not start handshake");
                                        }
                                    }
                                    Ok(false) => {}
                                    Err(error) => tracing::warn!(%error, peer = %datagram.peer, "cookie challenge failed"),
                                }
                            }
                        }
                        PacketKind::Handshake | PacketKind::Rekey if packet.header.sequence == 1 => {
                            let finish_session_id = packet.header.session_id;
                            for evicted in finish_pending(
                                &mut pending,
                                &mut active,
                                datagram.peer,
                                packet,
                                rekey_grace_period,
                                rx_rate_bytes_per_sec,
                                transport.config().max_datagram_size,
                                initial_wire_mtu,
                            ) {
                                router.unregister(evicted);
                            }
                            register_new_peers(&mut router, &active);

                            if let Some(peer) = active.get_mut(&finish_session_id)
                                && peer.endpoint == datagram.peer
                            {
                                match peer.session.seal(PacketKind::Keepalive, b"") {
                                    Ok(ack) => {
                                        let peer_name = peer.identity.name.clone();
                                        if let Err(error) = send_wire(
                                            &transport,
                                            datagram.peer,
                                            wrap(ack.encode(), obfuscation)?,
                                        ).await {
                                            tracing::debug!(
                                                peer = %peer_name,
                                                %error,
                                                "failed to send handshake finish acknowledgment"
                                            );
                                        }
                                    }
                                    Err(error) => {
                                        tracing::debug!(
                                            peer = %peer.identity.name,
                                            %error,
                                            "failed to seal handshake finish acknowledgment"
                                        );
                                    }
                                }
                            }
                        }
                        PacketKind::Rekey => {
                            if let Some(current) = active.get(&packet.header.session_id) {
                                if datagram.peer != current.endpoint {
                                    tracing::warn!(
                                        peer = %current.identity.name,
                                        current_endpoint = %current.endpoint,
                                        unauthenticated_endpoint = %datagram.peer,
                                        "ignoring rekey initiation from unauthenticated endpoint"
                                    );
                                    continue;
                                }

                                if current.session.key_phase() == packet.header.key_phase
                                    && let Ok(initiation @ HandshakeMessage::Initiation { .. }) =
                                        HandshakeMessage::decode(packet.payload.clone())
                                    && let Err(error) = begin_rekey(
                                        &transport,
                                        obfuscation,
                                        &mut pending,
                                        datagram.peer,
                                        current,
                                        initiation,
                                        per_source_pending_limit,
                                    )
                                    .await
                                {
                                    tracing::warn!(
                                        %error,
                                        peer = %current.identity.name,
                                        "could not start rekey"
                                    );
                                }
                            }
                        }
                        PacketKind::MtuProbe => {
                            let session_id = packet.header.session_id;
                            if let Some(peer) = active.get_mut(&session_id)
                                && peer.endpoint == datagram.peer
                                && let Ok(plaintext) = peer.session.open(packet)
                                && let Ok(probe) = MtuProbe::decode(&plaintext)
                                && usize::from(probe.datagram_size) == wire_bytes
                                && peer.rx_mtu.observe_received(wire_bytes)
                            {
                                peer.last_rx = std::time::Instant::now();
                                let ack = peer.session.seal(PacketKind::MtuProbeAck, &probe.encode())?;
                                if let Err(error) = send_wire(
                                    &transport,
                                    peer.endpoint,
                                    wrap(ack.encode(), obfuscation)?,
                                ).await {
                                    tracing::debug!(peer = %peer.identity.name, %error, "server MTU probe acknowledgement send failed");
                                }
                            }
                        }
                        PacketKind::MtuProbeAck => {
                            let session_id = packet.header.session_id;
                            if let Some(peer) = active.get_mut(&session_id)
                                && peer.endpoint == datagram.peer
                                && let Ok(plaintext) = peer.session.open(packet)
                                && let Ok(probe) = MtuProbe::decode(&plaintext)
                                && peer.tx_mtu.acknowledge(probe.nonce, usize::from(probe.datagram_size))
                            {
                                peer.last_rx = std::time::Instant::now();
                                transport.confirm_probe_size(usize::from(probe.datagram_size));
                                tracing::debug!(peer = %peer.identity.name, mtu = probe.datagram_size, "server path MTU probe acknowledged");
                            }
                        }
                        PacketKind::Keepalive => {
                            let session_id = packet.header.session_id;
                            if let Some(peer) = active.get_mut(&session_id) && peer.session.open(packet).is_ok(){
                                peer.last_rx = std::time::Instant::now();
                                if peer.endpoint != datagram.peer {
                                    tracing::info!(peer = %peer.identity.name, old = %peer.endpoint, new = %datagram.peer, "authenticated peer roamed");
                                    peer.endpoint = datagram.peer;
                                }
                                match peer.session.seal(PacketKind::Keepalive, b"") {
                                    Ok(packet) => match wrap(packet.encode(), obfuscation) {
                                        Ok(wire) => {
                                            if let Err(error) = send_wire(&transport, peer.endpoint, wire).await {
                                                tracing::debug!(peer = %peer.identity.name, %error, "keepalive acknowledgment send failed");
                                            }
                                        }
                                        Err(error) => tracing::debug!(peer = %peer.identity.name, %error, "keepalive acknowledgment wrap failed"),
                                    },
                                    Err(error) => tracing::debug!(peer = %peer.identity.name, %error, "keepalive acknowledgment seal failed"),
                                }
                            }
                        }
                        PacketKind::Data | PacketKind::DataTap | PacketKind::Close => {
                            let session_id = packet.header.session_id;
                            let packet_kind = packet.header.kind;
                            let Some(peer) = active.get_mut(&session_id) else { continue; };
                            match peer.session.open(packet) {
                                Ok(plaintext) => {
                                    peer.last_rx = std::time::Instant::now();
                                    if packet_kind == PacketKind::Close {
                                        let name = peer.identity.name.clone();
                                        active.remove(&session_id);
                                        router.unregister(session_id);
                                        tracing::info!(%name, "peer closed session");
                                        continue;
                                    }
                                    // Legacy empty-Data keepalives from an older packet format.
                                    if packet_kind == PacketKind::Data && plaintext.is_empty() {
                                        continue;
                                    }
                                    // The packet authenticated, so this is a valid roam.
                                    if peer.endpoint != datagram.peer {
                                        tracing::info!(peer = %peer.identity.name, old = %peer.endpoint, new = %datagram.peer, "authenticated peer roamed");
                                        peer.endpoint = datagram.peer;
                                    }
                                    route_inbound(&plane, &mut router, &mut active, session_id, packet_kind, &plaintext, wire_bytes).await;
                                }
                                Err(error) => tracing::warn!(%error, "discarding unauthenticated or replayed packet"),
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    .await;

    if let Some(history) = usage_history.as_mut() {
        history.record(active.iter());
        if let Err(error) = history.flush() {
            tracing::error!(%error, "could not persist peer usage history during shutdown");
        }
    }

    drop(status_tx);
    if let Err(error) = status_task.await {
        tracing::debug!(%error, "server status socket task stopped");
    }
    #[cfg(unix)]
    if let Err(error) = portal_task.await {
        tracing::debug!(%error, "server metrics portal task stopped");
    }
    close_all(&transport, &mut active, obfuscation).await;
    forwarding.cleanup();
    result
}
