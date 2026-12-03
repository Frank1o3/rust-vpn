use anyhow::{Context, Result, bail};
use rvpn_config::ClientConfig;
use rvpn_core::GuiStateHandle;
use rvpn_crypto::{AEAD_TAG_LEN, AuthConfig, ObfuscationKey};
use rvpn_interface::VirtualInterface;
use rvpn_protocol::{HEADER_LEN, MtuProbe, Packet, PacketKind, ProtectedSession};
use rvpn_transport::{MtuProbeTracker, OutboundQueue, SendOptions, TransportError, UdpTransport};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::handshake::{establish, maybe_rekey};

/// Why the data plane returned. Everything except `Shutdown` means the
/// session is gone but the local TUN device and routes are still up, so the
/// caller should re-handshake instead of tearing the client down.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataPlaneExit {
    /// The user/daemon asked us to stop.
    Shutdown,
    /// The server sent an authenticated Close.
    ServerClosed,
    /// No authenticated packet within `liveness.timeout_secs`, or a rekey failed.
    LinkLost,
}

fn wrap(encoded: bytes::Bytes, obfuscation: Option<&ObfuscationKey>) -> Result<bytes::Bytes> {
    Ok(match obfuscation {
        Some(key) => key.wrap(&encoded)?,
        None => encoded,
    })
}

fn seal_mtu_probe(
    session: &mut ProtectedSession,
    kind: PacketKind,
    probe: MtuProbe,
    target_size: usize,
    obfuscation: Option<&ObfuscationKey>,
) -> Result<bytes::Bytes> {
    let wrapper_base = if obfuscation.is_some() { 13 } else { 0 };
    let plaintext_size = target_size
        .checked_sub(HEADER_LEN + AEAD_TAG_LEN + wrapper_base)
        .context("MTU probe target is smaller than protocol overhead")?;
    if plaintext_size < MtuProbe::ENCODED_LEN {
        bail!("MTU probe target cannot hold its control payload");
    }
    let mut plaintext = vec![0; plaintext_size];
    plaintext[..MtuProbe::ENCODED_LEN].copy_from_slice(&probe.encode());
    let encoded = session.seal(kind, &plaintext)?.encode();
    let wire = match obfuscation {
        Some(key) => key.wrap_to_size(&encoded, target_size)?,
        None => encoded,
    };
    if wire.len() != target_size {
        bail!("MTU probe did not reach its target datagram size");
    }
    Ok(wire)
}

async fn update_tunnel_mtu(
    tun: Option<&VirtualInterface>,
    tap: Option<&VirtualInterface>,
    tx_path: &MtuProbeTracker,
    rx_path: &MtuProbeTracker,
    wire_overhead: usize,
    maximum_inner_mtu: u16,
) -> Result<()> {
    let inner_mtu = tx_path
        .effective_mtu()
        .min(rx_path.effective_mtu())
        .saturating_sub(wire_overhead)
        .clamp(576, usize::from(maximum_inner_mtu)) as u16;
    for device in tun.into_iter().chain(tap) {
        if device.mtu() != inner_mtu {
            device.set_mtu(inner_mtu).await?;
            tracing::info!(interface = %device.name(), mtu = inner_mtu, "updated tunnel MTU from authenticated path probes");
        }
    }
    Ok(())
}

fn mark_disconnected(gui_state: &Option<GuiStateHandle>) {
    if let Some(state) = gui_state {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disconnected();
    }
}

fn record_tx(gui_state: &Option<GuiStateHandle>, bytes: usize) {
    if let Some(state) = gui_state {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_tx(bytes);
    }
}

fn record_rx(gui_state: &Option<GuiStateHandle>, bytes: usize) {
    if let Some(state) = gui_state {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_rx(bytes);
    }
}

/// Send `wire` bytes to `peer`, reporting path failures to the adaptive MTU.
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

#[allow(clippy::too_many_arguments)]
pub async fn run_data_plane(
    mut session: ProtectedSession,
    transport: &UdpTransport,
    config: &ClientConfig,
    server: SocketAddr,
    auth: &AuthConfig,
    obfuscation: Option<&ObfuscationKey>,
    tun: Option<&VirtualInterface>,
    tap: Option<&VirtualInterface>,
    mut shutdown_signal: impl std::future::Future<Output = Result<()>> + Unpin,
    gui_state: Option<GuiStateHandle>,
) -> Result<DataPlaneExit> {
    let keepalive = transport.keepalive();
    let started = Instant::now();
    let (outbound, mut outbound_rx) = OutboundQueue::new(256);
    let mut telemetry = tokio::time::interval(Duration::from_millis(250));
    let mut mtu_probe_tick = tokio::time::interval(Duration::from_secs(1));
    let wire_overhead = HEADER_LEN
        + AEAD_TAG_LEN
        + if obfuscation.is_some() {
            rvpn_crypto::OBFUSCATION_OVERHEAD
        } else {
            0
        };
    let maximum_inner_mtu = config.interface.mtu.unwrap_or_else(|| {
        u16::try_from(
            transport
                .config()
                .max_datagram_size
                .saturating_sub(wire_overhead),
        )
        .unwrap_or(u16::MAX)
    });
    let initial_wire_mtu = tun
        .or(tap)
        .map(|device| usize::from(device.mtu()) + wire_overhead)
        .unwrap_or_else(|| transport.effective_mtu());
    let tx_path = MtuProbeTracker::new(
        transport.config().max_datagram_size,
        transport.effective_mtu(),
    );
    let rx_path = MtuProbeTracker::new(transport.config().max_datagram_size, initial_wire_mtu);

    // Dead-link detection: `last_rx` moves only on *authenticated* packets, so
    // spoofed or replayed datagrams cannot keep a dead session alive.
    let liveness_timeout = config.liveness.timeout();
    let mut liveness_check = tokio::time::interval(Duration::from_secs(5));
    let mut last_rx = Instant::now();

    // Time-based rekey must not depend on outbound traffic, so it gets its own timer.
    let mut rekey_check = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            signal = &mut shutdown_signal => {
                signal?;

                let close = session.seal(PacketKind::Close, b"")?;
                let wire = wrap(close.encode(), obfuscation)?;

                match send_wire(transport, server, wire).await {
                    Ok(bytes) => {
                        tracing::info!(bytes, server = %server, "sent authenticated close packet");
                    }
                    Err(error) => {
                        tracing::error!(%error, server = %server, "failed to send authenticated close packet");
                    }
                }

                mark_disconnected(&gui_state);
                return Ok(DataPlaneExit::Shutdown);
            }
            _ = telemetry.tick() => {
                if let Some(state) = &gui_state {
                    let metrics = transport.metrics_snapshot();
                    let mut mtu = transport.mtu_snapshot();
                    mtu.target_mtu = usize::from(maximum_inner_mtu);
                    mtu.effective_mtu = tx_path
                        .effective_mtu()
                        .min(rx_path.effective_mtu())
                        .saturating_sub(wire_overhead)
                        .clamp(576, usize::from(maximum_inner_mtu));
                    mtu.minimum_mtu = 576;
                    mtu.maximum_mtu = usize::from(maximum_inner_mtu);
                    mtu.probing = tx_path.probing();
                    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                    state.set_uptime(started.elapsed());
                    if metrics.mtu_changes > state.mtu_changes {
                        if mtu.effective_mtu > state.effective_mtu {
                            state.set_mtu_change_reason(rvpn_transport::MtuChangeReason::ProbeUp);
                        } else if mtu.effective_mtu < state.effective_mtu {
                            state.set_mtu_change_reason(
                                rvpn_transport::MtuChangeReason::PathMtuExceeded,
                            );
                        }
                    }
                    state.update_transport(metrics, mtu);
                    state.set_key_phase(session.key_phase());
                }
            }
            _ = mtu_probe_tick.tick() => {
                if tx_path.reduce_to(transport.effective_mtu()) {
                    update_tunnel_mtu(tun, tap, &tx_path, &rx_path, wire_overhead, maximum_inner_mtu).await?;
                }
                if let Some(candidate) = tx_path.begin_probe() {
                    let probe = MtuProbe {
                        nonce: candidate.nonce,
                        datagram_size: candidate.datagram_size as u16,
                    };
                    match seal_mtu_probe(&mut session, PacketKind::MtuProbe, probe, candidate.datagram_size, obfuscation) {
                        Ok(wire) => {
                            if let Err(error) = transport.send_probe_to(server, wire, SendOptions::default()).await {
                                tx_path.record_failure(candidate.datagram_size);
                                tracing::debug!(%error, size = candidate.datagram_size, "client MTU growth probe send failed");
                            }
                        }
                        Err(error) => {
                            tx_path.record_failure(candidate.datagram_size);
                            tracing::debug!(%error, "could not construct client MTU probe");
                        }
                    }
                }
            }
            _ = liveness_check.tick() => {
                if let Some(limit) = liveness_timeout {
                    let silent_for = last_rx.elapsed();
                    if silent_for > limit {
                        tracing::warn!(
                            silent_secs = silent_for.as_secs(),
                            limit_secs = limit.as_secs(),
                            "no authenticated packet from server; treating link as dead"
                        );
                        mark_disconnected(&gui_state);
                        return Ok(DataPlaneExit::LinkLost);
                    }
                }
            }
            _ = rekey_check.tick() => {
                match maybe_rekey(&mut session, transport, server, auth, obfuscation, &config.handshake, &config.rekey).await {
                    Ok(true) => {
                        last_rx = Instant::now();
                        if let Some(state) = &gui_state {
                            state.lock().unwrap_or_else(|e| e.into_inner()).set_key_phase(session.key_phase());
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(%error, "scheduled rekey failed; reconnecting");
                        mark_disconnected(&gui_state);
                        return Ok(DataPlaneExit::LinkLost);
                    }
                }
            }
            () = keepalive.wait_for_due() => {
                match session.seal(PacketKind::Keepalive, b"") {
                    Ok(sealed) => {
                        match wrap(sealed.encode(), obfuscation) {
                            Ok(wire) => {
                                if let Err(e) = send_wire(transport, server, wire).await {
                                    tracing::debug!(%e, "keepalive send failed");
                                } else {
                                    keepalive.record_keepalive_sent();
                                    tracing::debug!("sent keepalive to server");
                                }
                            }
                            Err(e) => tracing::debug!(%e, "keepalive wrap failed"),
                        }
                    }
                    Err(e) => tracing::debug!(%e, "keepalive seal failed; session may need rekey"),
                }
            }
            queued = outbound_rx.recv() => {
                if let Some(datagram) = queued
                    && let Err(e) = send_wire(transport, datagram.peer, datagram.payload).await
                {
                    tracing::debug!(%e, "queued datagram send failed");
                }
            }
            packet = async {
                if let Some(dev) = tun {
                    dev.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                let packet = packet?;
                record_tx(&gui_state, packet.len());
                match maybe_rekey(&mut session, transport, server, auth, obfuscation, &config.handshake, &config.rekey).await {
                    Ok(true) => last_rx = Instant::now(),
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(%error, "rekey failed; reconnecting");
                        mark_disconnected(&gui_state);
                        return Ok(DataPlaneExit::LinkLost);
                    }
                }
                let sealed = session.seal(PacketKind::Data, &packet)?;
                let wire = wrap(sealed.encode(), obfuscation)?;
                if let Err(e) = outbound.try_enqueue(server, wire) {
                    transport.record_dropped_backpressure();
                    tracing::debug!(%e, "outbound queue full; dropping TUN packet under backpressure");
                }
            }
            frame = async {
                if let Some(dev) = tap {
                    dev.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                let frame = frame?;
                record_tx(&gui_state, frame.len());
                match maybe_rekey(&mut session, transport, server, auth, obfuscation, &config.handshake, &config.rekey).await {
                    Ok(true) => last_rx = Instant::now(),
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(%error, "rekey failed; reconnecting");
                        mark_disconnected(&gui_state);
                        return Ok(DataPlaneExit::LinkLost);
                    }
                }
                let sealed = session.seal(PacketKind::DataTap, &frame)?;
                let wire = wrap(sealed.encode(), obfuscation)?;
                if let Err(e) = outbound.try_enqueue(server, wire) {
                    transport.record_dropped_backpressure();
                    tracing::debug!(%e, "outbound queue full; dropping TAP frame under backpressure");
                }
            }
            datagram = transport.receive() => {
                let datagram = datagram?;
                if datagram.peer != server { continue; }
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
                    Ok(packet) if packet.header.kind == PacketKind::Data || packet.header.kind == PacketKind::DataTap => packet,
                    Ok(packet) if packet.header.kind == PacketKind::Keepalive => {
                        if session.open(packet).is_ok() {
                            last_rx = Instant::now();
                        }
                        continue;
                    }
                    Ok(packet) if packet.header.kind == PacketKind::Close => {
                        if session.open(packet).is_ok() {
                            tracing::info!("server closed the session");
                            mark_disconnected(&gui_state);
                            return Ok(DataPlaneExit::ServerClosed);
                        }
                        continue;
                    }
                    Ok(packet) if packet.header.kind == PacketKind::Rekey => {
                        if session.open(packet).is_ok() {
                            match establish(transport, server, auth, obfuscation, &config.handshake, Some(&session)).await {
                                Ok(new_session) => {
                                    session = new_session;
                                    last_rx = Instant::now();
                                    tracing::info!(key_phase = session.key_phase(), "rotated RVPN session keys at server request");
                                    if let Some(state) = &gui_state {
                                        state.lock().unwrap_or_else(|e| e.into_inner()).set_key_phase(session.key_phase());
                                    }
                                }
                                Err(error) => {
                                    tracing::warn!(%error, "server-requested rekey failed; reconnecting");
                                    mark_disconnected(&gui_state);
                                    return Ok(DataPlaneExit::LinkLost);
                                }
                            }
                        }
                        continue;
                    }
                    Ok(packet) if packet.header.kind == PacketKind::MtuProbe || packet.header.kind == PacketKind::MtuProbeAck => packet,
                    Ok(_) => continue,
                    Err(error) => {
                        tracing::warn!(%error, "discarding malformed RVPN packet");
                        continue;
                    }
                };
                if packet.header.kind == PacketKind::MtuProbe {
                    if let Ok(plaintext) = session.open(packet)
                        && let Ok(probe) = MtuProbe::decode(&plaintext)
                        && usize::from(probe.datagram_size) == wire_bytes
                    {
                        let previous_rx_mtu = rx_path.effective_mtu();
                        if !rx_path.observe_received(wire_bytes) {
                            continue;
                        }
                        if rx_path.effective_mtu() > previous_rx_mtu {
                            transport.record_path_mtu_change();
                        }
                        last_rx = Instant::now();
                        let ack = session.seal(PacketKind::MtuProbeAck, &probe.encode())?;
                        let wire = wrap(ack.encode(), obfuscation)?;
                        if let Err(error) = send_wire(transport, server, wire).await {
                            tracing::debug!(%error, "client MTU probe acknowledgement send failed");
                        }
                        update_tunnel_mtu(tun, tap, &tx_path, &rx_path, wire_overhead, maximum_inner_mtu).await?;
                    }
                    continue;
                }
                if packet.header.kind == PacketKind::MtuProbeAck {
                    if let Ok(plaintext) = session.open(packet)
                        && let Ok(probe) = MtuProbe::decode(&plaintext)
                        && tx_path.acknowledge(probe.nonce, usize::from(probe.datagram_size))
                        && transport.confirm_probe_size(usize::from(probe.datagram_size))
                    {
                        last_rx = Instant::now();
                        update_tunnel_mtu(tun, tap, &tx_path, &rx_path, wire_overhead, maximum_inner_mtu).await?;
                    }
                    continue;
                }
                let kind = packet.header.kind;
                match session.open(packet) {
                    Ok(plaintext) => {
                        last_rx = Instant::now();
                        let previous_rx_mtu = rx_path.effective_mtu();
                        if rx_path.observe_received(wire_bytes)
                            && rx_path.effective_mtu() > previous_rx_mtu
                        {
                            transport.record_path_mtu_change();
                            update_tunnel_mtu(tun, tap, &tx_path, &rx_path, wire_overhead, maximum_inner_mtu).await?;
                        }
                        if plaintext.is_empty() {
                            continue;
                        }
                        let target = if kind == PacketKind::DataTap { tap.or(tun) } else { tun.or(tap) };
                        if let Some(dev) = target {
                            dev.send(&plaintext).await?;
                            record_rx(&gui_state, plaintext.len());
                        }
                    }
                    Err(error) => tracing::warn!(%error, "discarding unauthenticated or replayed RVPN packet"),
                }
            }
        }
    }
}
