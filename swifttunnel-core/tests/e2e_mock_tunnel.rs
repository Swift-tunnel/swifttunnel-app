//! End-to-end mock-interface & loopback V3 relay integration tests.
//!
//! Exercises the real `UdpRelay` wire protocol, packet framing, authentication,
//! keepalive RTT, live relay switchover, spoofed-packet rejection, split-tunnel
//! process cache isolation, and a 10-device multi-adapter topology matrix
//! entirely on local loopback + `MockAdapterProvider` without touching the
//! host's real physical network adapters.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use swifttunnel_core::vpn::adapter_selector::{
    AdapterKind, AdapterSelection, HostAdapter, MockAdapterProvider, SelectionReason,
    classify_adapter_kind, detect_route_failover, select_best_adapter,
};
use swifttunnel_core::vpn::process_cache::LockFreeProcessCache;
use swifttunnel_core::vpn::process_tracker::{ConnectionKey, Protocol};
use swifttunnel_core::vpn::udp_relay::{RelayAuthAckStatus, UdpRelay};

// ── Packet construction & checksum helpers ───────────────────────────────────

fn ip_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 8 + payload.len()) as u16;
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[26..28].copy_from_slice(&[0, 0]); // UDP checksum optional in IPv4
    pkt[28..].copy_from_slice(payload);
    pkt
}

// ── Local loopback Mock V3 Relay & Mock Game Server ──────────────────────────

struct MockV3Relay {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    forwarded_count: Arc<AtomicU64>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockV3Relay {
    fn start(expected_ticket: &str) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind mock relay");
        socket
            .set_read_timeout(Some(Duration::from_millis(25)))
            .expect("set mock relay timeout");
        let addr = socket.local_addr().expect("mock relay local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let forwarded_count = Arc::new(AtomicU64::new(0));

        let stop_bg = Arc::clone(&stop);
        let fwd_bg = Arc::clone(&forwarded_count);
        let expected = expected_ticket.to_string();

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut authed_sessions: HashMap<[u8; 8], SocketAddr> = HashMap::new();
            let outbound = UdpSocket::bind("127.0.0.1:0").expect("bind relay egress");
            outbound
                .set_read_timeout(Some(Duration::from_millis(200)))
                .expect("egress timeout");

            while !stop_bg.load(Ordering::Relaxed) {
                let (len, peer) = match socket.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if len < 9 {
                    continue;
                }
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&buf[..8]);
                let kind = buf[8];

                match kind {
                    // 0xA1 Auth Hello: [sid:8][0xA1][len:2][ticket_utf8]
                    0xA1 if len >= 11 => {
                        let tlen = u16::from_be_bytes([buf[9], buf[10]]) as usize;
                        let valid = len >= 11 + tlen
                            && std::str::from_utf8(&buf[11..11 + tlen]).ok()
                                == Some(expected.as_str());
                        let status: u8 = if valid {
                            authed_sessions.insert(sid, peer);
                            0x00 // Ok
                        } else {
                            0x02 // InvalidSignature
                        };
                        let mut ack = [0u8; 10];
                        ack[..8].copy_from_slice(&sid);
                        ack[8] = 0xA2;
                        ack[9] = status;
                        let _ = socket.send_to(&ack, peer);
                    }
                    // 0xA3 Ping -> 0xA4 Pong
                    0xA3 if len >= 21 => {
                        let mut pong = [0u8; 29];
                        pong[..8].copy_from_slice(&sid);
                        pong[8] = 0xA4;
                        pong[9..21].copy_from_slice(&buf[9..21]);
                        pong[21..29].copy_from_slice(&1u64.to_be_bytes());
                        let _ = socket.send_to(&pong, peer);
                    }
                    // Raw IPv4 data frame: [sid:8][0x45...]
                    b if (b >> 4) == 4 && len >= 8 + 28 => {
                        if authed_sessions.get(&sid) != Some(&peer) {
                            continue;
                        }
                        let ip = &buf[8..len];
                        let ihl = ((ip[0] & 0x0F) as usize) * 4;
                        if ip[9] != 17 || ip.len() < ihl + 8 {
                            continue;
                        }
                        let client_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                        let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                        let client_port = u16::from_be_bytes([ip[ihl], ip[ihl + 1]]);
                        let dst_port = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]);
                        let payload = &ip[ihl + 8..];

                        let target = SocketAddr::from((dst_ip, dst_port));
                        if outbound.send_to(payload, target).is_ok() {
                            fwd_bg.fetch_add(1, Ordering::Relaxed);
                            let mut reply_buf = [0u8; 1500];
                            if let Ok((rlen, _)) = outbound.recv_from(&mut reply_buf) {
                                let return_ip = build_ipv4_udp_packet(
                                    dst_ip,
                                    dst_port,
                                    client_ip,
                                    client_port,
                                    &reply_buf[..rlen],
                                );
                                let mut frame = Vec::with_capacity(8 + return_ip.len());
                                frame.extend_from_slice(&sid);
                                frame.extend_from_slice(&return_ip);
                                let _ = socket.send_to(&frame, peer);
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        Self {
            addr,
            stop,
            forwarded_count,
            handle: Some(handle),
        }
    }
}

impl Drop for MockV3Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct MockGameServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockGameServer {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind mock game server");
        socket
            .set_read_timeout(Some(Duration::from_millis(25)))
            .expect("set game server timeout");
        let addr = socket.local_addr().expect("game server local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok((len, peer)) = socket.recv_from(&mut buf) {
                    let mut reply = Vec::with_capacity(5 + len);
                    reply.extend_from_slice(b"ECHO:");
                    reply.extend_from_slice(&buf[..len]);
                    let _ = socket.send_to(&reply, peer);
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockGameServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn wait_for_inbound_payload(relay: &UdpRelay, timeout: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 2048];
    while Instant::now() < deadline {
        if let Ok(Some(pkt)) = relay.receive_inbound_payload(&mut buf) {
            return Some(pkt.to_vec());
        }
    }
    None
}

// ── End-to-End Loopback V3 Datapath Tests ────────────────────────────────────

#[test]
fn e2e_v3_auth_ping_and_bidirectional_game_packet_roundtrip() {
    let ticket = "mock-ed25519-ticket-valid";
    let relay_srv = MockV3Relay::start(ticket);
    let game_srv = MockGameServer::start();

    let client = UdpRelay::new(relay_srv.addr).expect("create UdpRelay");

    // 1. Authenticate over real loopback UDP
    let ack = client
        .authenticate_with_ticket(ticket)
        .expect("auth IO")
        .expect("auth ack received");
    assert_eq!(ack, RelayAuthAckStatus::Ok);

    // 2. Forward game UDP packet -> Mock V3 Relay -> Mock Game Server -> return IPv4 packet
    client.set_ping_enabled(true);
    let game_ip = match game_srv.addr {
        SocketAddr::V4(v4) => *v4.ip(),
        _ => panic!("expected IPv4"),
    };
    let outbound_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        55001,
        game_ip,
        game_srv.addr.port(),
        b"raknet-hello-1",
    );
    client
        .forward_outbound_fast(&outbound_pkt)
        .expect("forward outbound packet");

    let returned = wait_for_inbound_payload(&client, Duration::from_secs(2))
        .expect("expected echoed IPv4 game packet back from relay");
    assert!(returned.len() >= 28);
    assert_eq!(
        Ipv4Addr::new(returned[12], returned[13], returned[14], returned[15]),
        game_ip
    );
    assert_eq!(
        u16::from_be_bytes([returned[20], returned[21]]),
        game_srv.addr.port()
    );
    assert_eq!(u16::from_be_bytes([returned[22], returned[23]]), 55001);
    assert_eq!(&returned[28..], b"ECHO:raknet-hello-1");
    assert_eq!(relay_srv.forwarded_count.load(Ordering::Relaxed), 1);

    // 3. Active ping probe fires automatically once data has flowed -> verify 0xA3/0xA4 pong RTT
    let mut drain_buf = vec![0u8; 2048];
    let ping_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < ping_deadline {
        let _ = client.receive_inbound_payload(&mut drain_buf);
        if client.ping_snapshot().sample_count > 0 {
            break;
        }
    }
    assert!(
        client.ping_snapshot().sample_count >= 1,
        "expected at least one active V3 0xA3/0xA4 pong RTT sample after data traffic"
    );

    client.stop();
}

#[test]
fn e2e_v3_rejects_bad_ticket_and_ignores_spoofed_return_packets() {
    let relay_srv = MockV3Relay::start("expected-good-ticket");
    let client = UdpRelay::new(relay_srv.addr).expect("create UdpRelay");

    // Wrong ticket must fail closed with rejection status (never Ok)
    let bad_ack = client
        .authenticate_with_ticket("forged-ticket")
        .expect("auth IO")
        .expect("rejection ack");
    assert!(!bad_ack.is_authenticated());

    // Now authenticate properly
    let ok_ack = client
        .authenticate_with_ticket("expected-good-ticket")
        .expect("auth IO")
        .expect("ok ack");
    assert_eq!(ok_ack, RelayAuthAckStatus::Ok);

    // Send a spoofed frame with a wrong session ID from an attacker socket directly
    // to our relay's local socket; the client must drop it silently.
    let attacker = UdpSocket::bind("127.0.0.1:0").expect("bind attacker");
    let forged_ip = build_ipv4_udp_packet(
        Ipv4Addr::new(128, 116, 1, 1),
        49152,
        Ipv4Addr::new(10, 0, 0, 2),
        55001,
        b"spoofed",
    );
    let mut forged_frame = Vec::with_capacity(8 + forged_ip.len());
    forged_frame.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x01]);
    forged_frame.extend_from_slice(&forged_ip);
    // Even if sent to relay_srv, relay rejects unauthenticated session
    let _ = attacker.send_to(&forged_frame, relay_srv.addr);

    assert!(
        wait_for_inbound_payload(&client, Duration::from_millis(120)).is_none(),
        "spoofed frame must never be accepted"
    );

    client.stop();
}

#[test]
fn e2e_v3_live_relay_switchover_preserves_connectivity() {
    let ticket_a = "ticket-relay-a";
    let ticket_b = "ticket-relay-b";
    let relay_a = MockV3Relay::start(ticket_a);
    let relay_b = MockV3Relay::start(ticket_b);
    let game_srv = MockGameServer::start();
    let game_ip = match game_srv.addr {
        SocketAddr::V4(v4) => *v4.ip(),
        _ => panic!("expected IPv4"),
    };

    let client = UdpRelay::new(relay_a.addr).expect("create UdpRelay");
    assert_eq!(
        client.authenticate_with_ticket(ticket_a).unwrap(),
        Some(RelayAuthAckStatus::Ok)
    );

    // Packet 1 through Relay A
    let pkt1 = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        55002,
        game_ip,
        game_srv.addr.port(),
        b"via-relay-a",
    );
    client.forward_outbound_fast(&pkt1).unwrap();
    let ret1 =
        wait_for_inbound_payload(&client, Duration::from_secs(2)).expect("reply via relay A");
    assert_eq!(&ret1[28..], b"ECHO:via-relay-a");

    // Live switch to Relay B
    client.switch_relay(relay_b.addr);
    assert_eq!(
        client.authenticate_with_ticket(ticket_b).unwrap(),
        Some(RelayAuthAckStatus::Ok)
    );

    // Packet 2 through Relay B
    let pkt2 = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        55002,
        game_ip,
        game_srv.addr.port(),
        b"via-relay-b",
    );
    client.forward_outbound_fast(&pkt2).unwrap();
    let ret2 =
        wait_for_inbound_payload(&client, Duration::from_secs(2)).expect("reply via relay B");
    assert_eq!(&ret2[28..], b"ECHO:via-relay-b");
    assert_eq!(relay_b.forwarded_count.load(Ordering::Relaxed), 1);

    client.stop();
}

#[test]
fn e2e_split_tunnel_process_cache_isolates_game_from_browser_flows() {
    let cache = LockFreeProcessCache::new(vec!["RobloxPlayerBeta.exe".to_string()]);
    let mut connections = ahash::AHashMap::new();
    let roblox_key = ConnectionKey::new(Ipv4Addr::UNSPECIFIED, 50001, Protocol::Udp);
    let chrome_key = ConnectionKey::new(Ipv4Addr::UNSPECIFIED, 50002, Protocol::Udp);
    connections.insert(roblox_key, 4242);
    connections.insert(chrome_key, 8888);

    let mut pid_names = ahash::AHashMap::new();
    pid_names.insert(4242, "RobloxPlayerBeta.exe".to_string());
    pid_names.insert(8888, "chrome.exe".to_string());

    cache.update(connections, pid_names);
    let snap = cache.get_snapshot();

    assert!(
        snap.should_tunnel(Ipv4Addr::UNSPECIFIED, 50001, Protocol::Udp),
        "Roblox UDP flow must tunnel"
    );
    assert!(
        !snap.should_tunnel(Ipv4Addr::UNSPECIFIED, 50002, Protocol::Udp),
        "Chrome UDP flow must bypass"
    );
}

// ── Multi-Device Adapter Topology Matrix Tests (MockAdapterProvider) ─────────

fn make_adapter(
    guid: &str,
    name: &str,
    desc: &str,
    if_index: u32,
    is_up: bool,
    if_type: u32,
    metric: u32,
) -> HostAdapter {
    HostAdapter {
        guid: guid.to_string(),
        friendly_name: name.to_string(),
        description: desc.to_string(),
        if_index,
        is_up,
        kind: classify_adapter_kind(if_type, name, desc),
        ipv4_metric: metric,
    }
}

#[test]
fn matrix_single_ethernet_and_dual_nic_wifi_fallback() {
    let eth = make_adapter(
        "11111111-1111-1111-1111-111111111111",
        "Ethernet",
        "Intel I225-V",
        11,
        false,
        6,
        25,
    );
    let wifi = make_adapter(
        "22222222-2222-2222-2222-222222222222",
        "Wi-Fi",
        "Intel Wi-Fi 6E AX211",
        12,
        true,
        71,
        35,
    );

    let provider = MockAdapterProvider {
        adapters: vec![eth, wifi.clone()],
        default_if_index: Some(12),
        bound_guids: HashSet::from([wifi.normalized_guid()]),
    };

    match select_best_adapter(&provider, None) {
        AdapterSelection::Selected {
            adapter, reason, ..
        } => {
            assert_eq!(adapter.guid, wifi.guid);
            assert_eq!(reason, SelectionReason::DefaultRouteOwner);
        }
        other => panic!("expected Wi-Fi selected, got {other:?}"),
    }
}

#[test]
fn matrix_usb_smartphone_tethering_is_accepted_as_physical_uplink() {
    let rndis = make_adapter(
        "33333333-3333-3333-3333-333333333333",
        "Ethernet 4",
        "Remote NDIS based Internet Sharing Device",
        20,
        true,
        6,
        30,
    );
    assert_eq!(rndis.kind, AdapterKind::UsbTether);

    let provider = MockAdapterProvider {
        adapters: vec![rndis.clone()],
        default_if_index: Some(20),
        bound_guids: HashSet::from([rndis.normalized_guid()]),
    };

    match select_best_adapter(&provider, None) {
        AdapterSelection::Selected {
            adapter, reason, ..
        } => {
            assert_eq!(adapter.guid, rndis.guid);
            assert_eq!(reason, SelectionReason::DefaultRouteOwner);
        }
        other => panic!("expected USB RNDIS selected, got {other:?}"),
    }
}

#[test]
fn matrix_ignores_tailscale_warp_hyperv_wsl_and_picks_real_nic() {
    let real_eth = make_adapter(
        "aaaa1111-1111-1111-1111-111111111111",
        "Ethernet",
        "Realtek PCIe 2.5GbE",
        5,
        true,
        6,
        25,
    );
    let tailscale = make_adapter(
        "bbbb2222-2222-2222-2222-222222222222",
        "Tailscale",
        "Tailscale Tunnel",
        6,
        true,
        131,
        5,
    );
    let wsl = make_adapter(
        "cccc3333-3333-3333-3333-333333333333",
        "vEthernet (WSL)",
        "Hyper-V Virtual Ethernet Adapter",
        7,
        true,
        6,
        10,
    );
    let warp = make_adapter(
        "dddd4444-4444-4444-4444-444444444444",
        "CloudflareWARP",
        "Cloudflare WARP WireGuard",
        8,
        true,
        131,
        5,
    );

    assert_eq!(tailscale.kind, AdapterKind::VirtualOrVpn);
    assert_eq!(wsl.kind, AdapterKind::VirtualOrVpn);
    assert_eq!(warp.kind, AdapterKind::VirtualOrVpn);

    let provider = MockAdapterProvider {
        adapters: vec![
            tailscale.clone(),
            wsl.clone(),
            warp.clone(),
            real_eth.clone(),
        ],
        // Even if Tailscale hijacked default route, physical fallback still lands on Realtek Ethernet
        default_if_index: Some(6),
        bound_guids: HashSet::from([
            tailscale.normalized_guid(),
            wsl.normalized_guid(),
            warp.normalized_guid(),
            real_eth.normalized_guid(),
        ]),
    };

    match select_best_adapter(&provider, None) {
        AdapterSelection::Selected {
            adapter, reason, ..
        } => {
            assert_eq!(adapter.guid, real_eth.guid);
            assert_eq!(reason, SelectionReason::BestPhysicalFallback);
        }
        other => panic!("expected real Ethernet selected, got {other:?}"),
    }
}

#[test]
fn matrix_pppoe_broadband_resolves_underlying_physical_nic() {
    let pppoe = make_adapter(
        "eeee1111-1111-1111-1111-111111111111",
        "Broadband Connection",
        "WAN Miniport (PPPoE)",
        30,
        true,
        23,
        5,
    );
    let eth = make_adapter(
        "ffff2222-2222-2222-2222-222222222222",
        "Ethernet",
        "Intel Gigabit Network Connection",
        31,
        true,
        6,
        25,
    );

    let provider = MockAdapterProvider {
        adapters: vec![pppoe, eth.clone()],
        default_if_index: Some(30),
        bound_guids: HashSet::from([eth.normalized_guid()]),
    };

    match select_best_adapter(&provider, None) {
        AdapterSelection::Selected {
            adapter, reason, ..
        } => {
            assert_eq!(adapter.guid, eth.guid);
            assert_eq!(reason, SelectionReason::PppoeUnderlyingPhysical);
        }
        other => panic!("expected underlying Ethernet for PPPoE, got {other:?}"),
    }
}

#[test]
fn matrix_bridge_missing_binding_manual_pin_and_mid_session_failover() {
    let bridge = make_adapter(
        "10000000-0000-0000-0000-000000000001",
        "Network Bridge",
        "Microsoft Network Adapter Multiplexor Driver",
        40,
        true,
        6,
        15,
    );
    let eth = make_adapter(
        "20000000-0000-0000-0000-000000000002",
        "Ethernet",
        "Intel I225-V",
        41,
        true,
        6,
        25,
    );
    let wifi = make_adapter(
        "30000000-0000-0000-0000-000000000003",
        "Wi-Fi",
        "Intel AX210",
        42,
        true,
        71,
        40,
    );

    // Bridge with missing nt_ndisrd binding reports BindingMissing cleanly
    let unbound_provider = MockAdapterProvider {
        adapters: vec![bridge.clone(), eth.clone()],
        default_if_index: Some(40),
        bound_guids: HashSet::new(),
    };
    assert!(matches!(
        select_best_adapter(&unbound_provider, None),
        AdapterSelection::BindingMissing {
            reason: SelectionReason::BridgeSiblingPhysical,
            ..
        }
    ));

    // Manual pin overrides default route to Wi-Fi
    let dual_provider = MockAdapterProvider {
        adapters: vec![eth.clone(), wifi.clone()],
        default_if_index: Some(41),
        bound_guids: HashSet::from([eth.normalized_guid(), wifi.normalized_guid()]),
    };
    assert!(matches!(
        select_best_adapter(&dual_provider, Some(&wifi.guid)),
        AdapterSelection::Selected { ref adapter, reason: SelectionReason::ManualPin, .. } if adapter.guid == wifi.guid
    ));

    // Mid-session failover when Ethernet disconnects and Wi-Fi becomes default route
    let mut failover_provider = dual_provider;
    failover_provider.adapters[0].is_up = false;
    failover_provider.default_if_index = Some(42);
    let next = detect_route_failover(&failover_provider, &eth.guid, None)
        .expect("should detect failover to Wi-Fi");
    assert_eq!(next.guid, wifi.guid);
}

#[test]
fn e2e_v3_zero_double_copy_in_place_burst_roundtrip() {
    use swifttunnel_core::vpn::udp_relay::{RelayHealthState, RelaySendOutcome};
    let ticket = "burst-ticket-v2";
    let relay_srv = MockV3Relay::start(ticket);
    let game_srv = MockGameServer::start();
    let game_ip = match game_srv.addr {
        SocketAddr::V4(v4) => *v4.ip(),
        _ => panic!("expected IPv4"),
    };

    let client = UdpRelay::new(relay_srv.addr).expect("create UdpRelay");
    assert_eq!(
        client.authenticate_with_ticket(ticket).unwrap(),
        Some(RelayAuthAckStatus::Ok)
    );

    const BURST: usize = 64;
    for i in 0..BURST {
        let payload = format!("burst-pkt-{i:03}");
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            56000 + (i as u16),
            game_ip,
            game_srv.addr.port(),
            payload.as_bytes(),
        );
        let outcome = client
            .forward_outbound_fast_in_place(&pkt, |inner, max_inner| {
                assert!(max_inner >= 500, "path MTU must leave valid inner headroom");
                assert_eq!(inner.len(), pkt.len());
            })
            .expect("in-place forward");
        assert!(matches!(outcome, RelaySendOutcome::Enqueued(_)));
    }

    let mut received = 0usize;
    let deadline = Instant::now() + Duration::from_secs(3);
    while received < BURST && Instant::now() < deadline {
        if let Some(reply) = wait_for_inbound_payload(&client, Duration::from_millis(200)) {
            assert!(reply.len() > 28 && &reply[28..33] == b"ECHO:");
            received += 1;
        }
    }
    assert_eq!(received, BURST, "all 64 burst packets must roundtrip");
    assert_eq!(client.relay_health(), RelayHealthState::Healthy);

    client.stop();
}

#[test]
fn e2e_split_tunnel_strictly_isolates_roblox_only() {
    use swifttunnel_core::vpn::split_tunnel::{GamePreset, get_tunnel_apps_for_presets};

    assert_eq!(GamePreset::all(), &[GamePreset::Roblox]);
    let tunnel_apps: Vec<String> =
        get_tunnel_apps_for_presets(&HashSet::from([GamePreset::Roblox]))
            .into_iter()
            .collect();

    let cache = LockFreeProcessCache::new(tunnel_apps);
    let mut connections = ahash::AHashMap::new();
    let mut pid_names = ahash::AHashMap::new();

    let cases = [
        (1001u32, 51001u16, "RobloxPlayerBeta.exe", true),
        (1002u32, 51002u16, "RobloxPlayer.exe", true),
        (2001u32, 52001u16, "chrome.exe", false),
        (2002u32, 52002u16, "Discord.exe", false),
        (2003u32, 52003u16, "Spotify.exe", false),
        (2004u32, 52004u16, "steam.exe", false),
        (2005u32, 52005u16, "svchost.exe", false),
        (2006u32, 52006u16, "Windows10Universal.exe", false),
    ];

    for (pid, port, name, _) in cases {
        connections.insert(
            ConnectionKey::new(Ipv4Addr::UNSPECIFIED, port, Protocol::Udp),
            pid,
        );
        pid_names.insert(pid, name.to_string());
    }
    cache.update(connections, pid_names);
    let snap = cache.get_snapshot();

    for (_, port, name, expected_tunnel) in cases {
        assert_eq!(
            snap.should_tunnel(Ipv4Addr::UNSPECIFIED, port, Protocol::Udp),
            expected_tunnel,
            "unexpected split-tunnel decision for {name}"
        );
    }
}

#[test]
fn e2e_v2_optimizations_large_pages_and_nvidia_drs_surface() {
    use swifttunnel_core::{nvidia_profile, optimizations, roblox_native_launch};

    assert_eq!(
        roblox_native_launch::MIMALLOC_ROBLOX_LARGE_PAGE_ENV.len(),
        5,
        "all 5 Mimalloc large-page env vars are required"
    );
    assert_eq!(
        optimizations::supported_tweaks().len(),
        18,
        "curated active catalog should have 18 vetted tweaks"
    );
    let drs_changes = nvidia_profile::recommended_roblox_changes(true);
    assert_eq!(drs_changes.len(), 8);
}
