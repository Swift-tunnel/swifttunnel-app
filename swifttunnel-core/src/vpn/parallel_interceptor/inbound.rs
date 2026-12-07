//! V3 inbound UDP relay receiver and Windows MSTCP Ethernet frame injector.

use super::*;

/// Configuration for inbound packet injection
#[derive(Clone)]
pub(super) struct InboundConfig {
    pub(super) physical_adapter_name: String,
    pub(super) adapter_mac: [u8; 6],
}

/// Zero-copy MSTCP Ethernet frame injector.
///
/// Caller has already received the UDP relay frame directly into
/// `buffer.buffer.0[6..]` (`[6..14]` = 8-byte relay session ID,
/// `[14..14+ip_len]` = IPv4 payload) and pre-filled `buffer.buffer.0[0..6]`
/// with the physical adapter MAC plus `PACKET_FLAG_ON_RECEIVE`. We only stamp
/// the 8 bytes of source MAC + EtherType (`[6..14]`) and send to MSTCP — zero
/// payload memcpy and zero 1.6 KB stack zero-initialization per packet.
pub(super) fn inject_inbound_packet_in_place(
    buffer: &mut ndisapi::IntermediateBuffer,
    ip_len: usize,
    adapter_handle: windows::Win32::Foundation::HANDLE,
    driver: &ndisapi::Ndisapi,
    packet_count: u64,
) -> Option<bool> {
    use ndisapi::EthMRequest;

    if ip_len < 20 {
        log::warn!("inject_inbound_packet: packet too small ({} bytes)", ip_len);
        return None;
    }

    let frame_len = 14 + ip_len;
    if frame_len > buffer.buffer.0.len() {
        log::warn!(
            "Inbound: packet too large for IntermediateBuffer ({} > {} bytes), dropping",
            frame_len,
            buffer.buffer.0.len()
        );
        return None;
    }

    // Log first 10 packets for debugging
    if packet_count < 10 {
        let ip_packet = &buffer.buffer.0[14..frame_len];
        let src_ip =
            std::net::Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]);
        let dst_ip =
            std::net::Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);
        log::debug!(
            "inject_inbound_packet #{}: {} -> {}, proto={}, {} bytes",
            packet_count,
            src_ip,
            dst_ip,
            ip_packet[9],
            ip_len,
        );
    }

    // Overwrite the 8-byte session ID slot [6..14] with locally-administered
    // source MAC + IPv4 EtherType (0x0800). Destination MAC [0..6] and IPv4
    // payload [14..frame_len] are already in place.
    buffer.buffer.0[6..14].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00]);
    buffer.length = frame_len as u32;

    let mut to_mstcp: EthMRequest<1> = EthMRequest::new(adapter_handle);
    if to_mstcp.push(buffer).is_err() {
        log::warn!("Inbound: failed to push buffer");
        return Some(false);
    }

    if let Err(e) = driver.send_packets_to_mstcp::<1>(&to_mstcp) {
        if packet_count < 10 {
            log::warn!("Inbound: send_packets_to_mstcp failed: {:?}", e);
        }
        return Some(false);
    }

    Some(true)
}

/// V3 Inbound receiver thread - reads unencrypted packets from UDP relay
/// and injects to MSTCP
///
/// - Receives packets from UdpRelay (already stripped of session ID)
/// - Injects to MSTCP
pub(super) fn run_v3_inbound_receiver(
    relay: Arc<crate::vpn::udp_relay::UdpRelay>,
    config: InboundConfig,
    stop_flag: Arc<AtomicBool>,
    throughput: ThroughputStats,
) -> VpnResult<()> {
    log::info!("========================================");
    log::info!("V3 INBOUND RECEIVER STARTING");
    log::info!("========================================");
    log::info!("  Relay: {}", relay.relay_addr());
    log::info!("  Diagnostic ID: {:016x}", relay.support_id());
    log::info!("  Adapter: {}", config.physical_adapter_name);
    // Open driver ONCE at thread start (not per-packet!)
    let driver = match ndisapi::Ndisapi::new("NDISRD") {
        Ok(d) => {
            log::info!("V3 inbound receiver: ndisapi driver opened successfully");
            d
        }
        Err(e) => {
            log::error!("========================================");
            log::error!("V3 INBOUND RECEIVER FATAL ERROR");
            log::error!("Failed to open ndisapi driver: {}", e);
            log::error!("Inbound traffic will NOT work!");
            log::error!("========================================");
            return Err(VpnError::SplitTunnel(format!(
                "V3 inbound receiver failed to open driver: {}",
                e
            )));
        }
    };

    let adapters = match driver.get_tcpip_bound_adapters_info() {
        Ok(a) => a,
        Err(e) => {
            log::error!("========================================");
            log::error!("V3 INBOUND RECEIVER FATAL ERROR");
            log::error!("Failed to get adapters: {}", e);
            log::error!("Inbound traffic will NOT work!");
            log::error!("========================================");
            return Err(VpnError::SplitTunnel(format!(
                "V3 inbound receiver failed to get adapters: {}",
                e
            )));
        }
    };

    let adapter = match adapters
        .iter()
        .find(|a| a.get_name() == config.physical_adapter_name)
    {
        Some(a) => a,
        None => {
            log::error!("========================================");
            log::error!("V3 INBOUND RECEIVER FATAL ERROR");
            log::error!(
                "Physical adapter '{}' not found!",
                config.physical_adapter_name
            );
            log::error!("Available adapters:");
            for a in adapters.iter() {
                log::error!("  - {}", a.get_name());
            }
            log::error!("Inbound traffic will NOT work!");
            log::error!("========================================");
            return Err(VpnError::SplitTunnel(format!(
                "V3 inbound receiver physical adapter '{}' not found",
                config.physical_adapter_name
            )));
        }
    };

    let adapter_handle = adapter.get_handle();
    log::info!("V3 inbound receiver: adapter handle acquired, ready to inject packets");
    crate::vpn::udp_relay::boost_tunnel_thread_priority("v3-inbound-receiver");

    // Pre-allocate ONE IntermediateBuffer and pre-populate the invariant
    // destination MAC + receive direction flag once. Relay frames are received
    // directly into `rx_buffer.buffer.0[6..]` so the IPv4 payload lands at
    // offset 14 with zero per-packet copy and zero 1.6 KB stack zero-fill.
    let mut rx_buffer = ndisapi::IntermediateBuffer::default();
    rx_buffer.buffer.0[0..6].copy_from_slice(&config.adapter_mac);
    rx_buffer.device_flags = ndisapi::DirectionFlags::PACKET_FLAG_ON_RECEIVE;

    let mut packets_received = 0u64;
    let mut packets_injected = 0u64;
    let mut cloud_replies: ahash::AHashMap<Ipv4Addr, (u64, u64)> = ahash::AHashMap::new();
    // Debug harnesses can count an exact or external peer without changing
    // packet admission. Release builds keep the existing Doha-only diagnostics.
    #[cfg(debug_assertions)]
    let test_return_peer = std::env::var("SWIFTTUNNEL_TEST_RETURN_PEER")
        .ok()
        .and_then(|value| value.parse::<Ipv4Addr>().ok());
    #[cfg(debug_assertions)]
    let test_return_external =
        std::env::var("SWIFTTUNNEL_TEST_RETURN_PEER").is_ok_and(|value| value == "external");
    #[cfg(not(debug_assertions))]
    let test_return_peer: Option<Ipv4Addr> = None;
    #[cfg(not(debug_assertions))]
    let test_return_external = false;
    let mut inject_errors = 0u64;
    let mut inject_skipped = 0u64;

    // Health monitoring timestamps (cheap ~2ns GetTickCount64 on hot loop)
    let start_ms = crate::vpn::udp_relay::now_mono_ms();
    let mut last_packet_ms: Option<u64> = None;
    let mut last_health_check_ms = start_ms;
    let mut no_traffic_warning_logged = false;
    let mut first_outbound_ms: Option<u64> = None;
    let mut last_support_log: Option<(u64, crate::vpn::udp_relay::RelayHealthState)> = None;

    // Health check constants
    const HEALTH_CHECK_INTERVAL_MS: u64 = 5_000;
    #[allow(dead_code)]
    const NO_TRAFFIC_WARNING_SECS: u64 = V3_NO_INBOUND_WARNING_SECS;

    // Keepalive interval for relay - must match udp_relay::KEEPALIVE_INTERVAL (15s)
    // 20s was too long and could cause NAT timeout on strict networks (Error 277)
    let mut last_keepalive_ms = start_ms;
    const KEEPALIVE_INTERVAL_MS: u64 = 15_000;

    log::info!("V3 inbound receiver: entering main loop, waiting for relay traffic...");

    loop {
        if stop_flag.load(Ordering::Acquire) {
            log::info!("V3 inbound receiver: stop flag set, exiting loop");
            break;
        }

        let now_ms = crate::vpn::udp_relay::now_mono_ms();

        // === HEALTH CHECK (every 5 seconds) ===
        if now_ms.saturating_sub(last_health_check_ms) >= HEALTH_CHECK_INTERVAL_MS {
            last_health_check_ms = now_ms;
            let uptime_secs = now_ms.saturating_sub(start_ms) / 1000;

            let tx_bytes = throughput.bytes_tx.load(Ordering::Relaxed);
            if packets_received == 0 && tx_bytes > 0 && first_outbound_ms.is_none() {
                first_outbound_ms = Some(now_ms);
            }
            let outbound_wait_secs =
                first_outbound_ms.map(|first| now_ms.saturating_sub(first) / 1000);

            // Check for "outbound relay traffic sent but no inbound response" condition.
            // Pure idle startup is common while Roblox is not yet sending game packets,
            // so do not emit the scary relay warning until we have actually tried to
            // tunnel traffic and waited for return packets.
            if should_log_no_inbound_warning(
                packets_received,
                outbound_wait_secs,
                no_traffic_warning_logged,
            ) {
                no_traffic_warning_logged = true;
                log::warn!(
                    "V3 data path: no return data after {}s of outbound activity (uptime={}s, tx_bytes={}). Authentication/control replies alone do not verify game traffic; compare relay-side receive, forwarding and return counters.",
                    outbound_wait_secs.unwrap_or_default(),
                    uptime_secs,
                    tx_bytes
                );
                relay.log_support_snapshot("no_return_data");
            }

            // Periodic health log
            let rx_bytes = throughput.bytes_rx.load(Ordering::Relaxed);
            let rx_rate = rx_bytes.checked_div(uptime_secs).unwrap_or(0);
            // Evaluate relay health and refresh path MTU off the reader hot path
            relay.refresh_path_mtu_if_due();
            relay.check_health();
            let health = relay.relay_health();

            if should_log_relay_support(
                last_support_log.map(|(at_ms, old)| (now_ms.saturating_sub(at_ms) / 1000, old)),
                health,
            ) {
                let reason = match last_support_log {
                    None => "initial",
                    Some((_, old)) if old != health => "health_changed",
                    _ => "periodic",
                };
                last_support_log = Some((now_ms, health));
                relay.log_support_snapshot(reason);
                log::info!(
                    "V3 receive support: diagnostic={:016x} uptime_s={} data_received={} data_injected={} inject_errors={} inject_skipped={} rx_bytes={} rx_average_Bps={} last_data_age_s={:?}",
                    relay.support_id(),
                    uptime_secs,
                    packets_received,
                    packets_injected,
                    inject_errors,
                    inject_skipped,
                    rx_bytes,
                    rx_rate,
                    last_packet_ms.map(|last| now_ms.saturating_sub(last) / 1000)
                );
            }

            // === STALE TRAFFIC DETECTION ===
            // If relay was previously working but stopped sending traffic,
            // increase keepalive frequency to recover the connection faster.
            if let Some(last) = last_packet_ms {
                let silence_secs = now_ms.saturating_sub(last) / 1000;
                if silence_secs >= 30 && now_ms.saturating_sub(last_keepalive_ms) >= 5_000 {
                    // Send keepalive bursts every 5s (instead of normal 15s) while stale
                    last_keepalive_ms = now_ms;
                    if let Err(e) = relay.send_keepalive_burst() {
                        log::warn!("V3 inbound receiver: stale keepalive burst failed: {}", e);
                    } else {
                        log::debug!(
                            "V3 inbound receiver: {}s silence, sent recovery keepalive burst (health={})",
                            silence_secs,
                            health.as_str()
                        );
                    }
                }
            }
        }

        // === KEEPALIVE (every 15 seconds) ===
        if now_ms.saturating_sub(last_keepalive_ms) >= KEEPALIVE_INTERVAL_MS {
            last_keepalive_ms = now_ms;
            if let Err(e) = relay.send_keepalive() {
                log::warn!("V3 inbound receiver: keepalive failed: {}", e);
            }
        }

        // === RECEIVE PACKET FROM RELAY (ZERO-COPY INTO INTERMEDIATE BUFFER) ===
        let received_meta = match relay.receive_inbound_payload(&mut rx_buffer.buffer.0[6..]) {
            Ok(Some(ip_packet)) => {
                let len = ip_packet.len();
                let cloud_source = if len >= 20 && ip_packet[0] >> 4 == 4 {
                    let src =
                        Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]);
                    (crate::vpn::cloud_game_routes::is_cloud_game_ip(src)
                        || test_return_peer == Some(src)
                        || (test_return_external
                            && !crate::geolocation::is_roblox_game_server_ip(src)))
                    .then_some(src)
                } else {
                    None
                };
                if log::log_enabled!(log::Level::Trace)
                    && let Some((src_ip, src_port, _, dst_port)) = voice_flow_endpoints(ip_packet)
                {
                    log::trace!(
                        "VOICE in: {}:{} -> :{} len={}",
                        src_ip,
                        src_port,
                        dst_port,
                        len
                    );
                }
                Ok(Some((len, cloud_source)))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };

        match received_meta {
            Ok(Some((len, cloud_source))) => {
                packets_received += 1;
                last_packet_ms = Some(now_ms);
                if let Some(src) = cloud_source
                    && (cloud_replies.len() < 16 || cloud_replies.contains_key(&src))
                {
                    cloud_replies.entry(src).or_default().0 += 1;
                }

                // Track throughput
                throughput.bytes_rx.fetch_add(len as u64, Ordering::Relaxed);

                // Log first 10 received packets at INFO level
                if packets_received <= 10 {
                    log::info!(
                        "V3 inbound: received packet #{} ({} bytes)",
                        packets_received,
                        len
                    );
                }

                // Inject to MSTCP in place (zero payload copy)
                match inject_inbound_packet_in_place(
                    &mut rx_buffer,
                    len,
                    adapter_handle,
                    &driver,
                    packets_received,
                ) {
                    Some(true) => {
                        packets_injected += 1;
                        if let Some(src) = cloud_source
                            && let Some(counts) = cloud_replies.get_mut(&src)
                        {
                            counts.1 += 1;
                            if counts.1 == 1 {
                                log::info!("Cloud gameplay reply injected: {src} via relay");
                            }
                        }
                        relay.record_inject_outcome(true);
                        if packets_injected <= 10 {
                            log::info!(
                                "V3 inbound: injected packet #{} ({} bytes)",
                                packets_injected,
                                len
                            );
                        }
                    }
                    Some(false) => {
                        inject_errors += 1;
                        relay.record_inject_outcome(false);
                        let streak = relay.inject_error_streak();
                        if crate::vpn::relay_support::log_counter_example(inject_errors) {
                            log::error!(
                                "V3 inbound: FAILED to inject packet #{} (streak={}, total_errors={})",
                                packets_received,
                                streak,
                                inject_errors
                            );
                        }
                    }
                    None => {
                        // Packet skipped (e.g., too small), distinct from driver rejection.
                        inject_skipped += 1;
                    }
                }
            }
            Ok(None) => {
                // No packet available (socket timeout already acts as sleep)
                continue;
            }
            Err(_) => {
                // UdpRelay samples the error with its OS code and keeps totals.
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    // === FINAL STATS ===
    let end_ms = crate::vpn::udp_relay::now_mono_ms();
    let total_uptime = end_ms.saturating_sub(start_ms) / 1000;
    let (sent, recv) = relay.stats();
    relay.log_support_snapshot("receiver_stopped");
    log::info!("========================================");
    log::info!("V3 INBOUND RECEIVER STOPPED");
    for (ip, (received, injected)) in &cloud_replies {
        log::info!("Cloud gameplay return totals: {ip} received={received} injected={injected}");
    }
    log::info!("========================================");
    log::info!("  Uptime: {}s", total_uptime);
    log::info!("  Packets received: {}", packets_received);
    log::info!("  Packets injected: {}", packets_injected);
    log::info!("  Inject errors: {}", inject_errors);
    log::info!("  Inject skipped: {}", inject_skipped);
    log::info!("  Relay stats: sent={}, recv={}", sent, recv);
    log::info!(
        "  Total RX bytes: {}",
        throughput.bytes_rx.load(Ordering::Relaxed)
    );

    let total_tx_bytes = throughput.bytes_tx.load(Ordering::Relaxed);
    let final_outbound_wait_secs =
        first_outbound_ms.map(|first| end_ms.saturating_sub(first) / 1000);
    if total_tx_bytes > 0
        && should_log_no_inbound_warning(packets_received, final_outbound_wait_secs, false)
    {
        log::error!("========================================");
        log::error!("CRITICAL: V3 session ended with ZERO inbound traffic!");
        log::error!(
            "Outbound wait: {}s",
            final_outbound_wait_secs.unwrap_or_default()
        );
        log::error!("Outbound bytes sent: {}", total_tx_bytes);
        log::error!(
            "No return data reached this receiver. This alone does not identify whether the network, relay forwarding, or destination dropped it."
        );
        log::error!("========================================");
    }
    log::info!("========================================");
    Ok(())
}

pub(super) fn should_log_relay_support(
    previous: Option<(u64, crate::vpn::udp_relay::RelayHealthState)>,
    current: crate::vpn::udp_relay::RelayHealthState,
) -> bool {
    previous.is_none_or(|(elapsed_s, old)| old != current || elapsed_s >= 60)
}

pub(super) fn should_log_no_inbound_warning(
    packets_received: u64,
    outbound_wait_secs: Option<u64>,
    already_logged: bool,
) -> bool {
    packets_received == 0
        && !already_logged
        && outbound_wait_secs
            .map(|secs| secs >= V3_NO_INBOUND_WARNING_SECS)
            .unwrap_or(false)
}
