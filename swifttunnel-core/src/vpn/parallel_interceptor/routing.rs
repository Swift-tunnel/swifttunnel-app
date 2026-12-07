//! L2/L3/L4 packet header parsing (Ethernet, 802.1Q VLAN, PPPoE, LLC/SNAP, IPv4)
//! and split-tunnel routing classifier.

use super::*;

/// Parse the IPv4 payload offset from an Ethernet frame.
///
/// Supports:
/// - Untagged Ethernet IPv4
/// - Single/double 802.1Q/802.1ad VLAN tags
/// - PPPoE session frames carrying IPv4 (common on fiber/DSL ISPs)
/// - PPP frames from WAN miniports (with/without Address+Control bytes)
/// - Raw IPv4 packets on non-Ethernet adapters
#[inline(always)]
pub(super) fn is_valid_ipv4_header_offset(data: &[u8], ip_start: usize) -> bool {
    if data.len() < ip_start + 20 {
        return false;
    }
    if (data[ip_start] >> 4) != 4 {
        return false;
    }
    let ihl = ((data[ip_start] & 0x0F) as usize) * 4;
    if ihl < 20 {
        return false;
    }
    data.len() >= ip_start + ihl
}

#[inline(always)]
pub(super) fn looks_like_raw_ipv4_packet(data: &[u8]) -> bool {
    if !is_valid_ipv4_header_offset(data, 0) {
        return false;
    }

    let ihl = ((data[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;

    if total_len < ihl {
        return false;
    }

    // On raw adapters, packet buffers can include trailing padding but should
    // never be shorter than the declared IPv4 total length.
    data.len() >= total_len
}

#[inline(always)]
pub(super) fn parse_ppp_ipv4_payload_offset(data: &[u8], start: usize) -> Option<usize> {
    let mut ip_start = start;
    if data.len() < ip_start + 1 {
        return None;
    }

    // Address/Control bytes can be present (0xFF, 0x03) or compressed away (ACFC).
    if data.len() >= ip_start + 2 && data[ip_start] == 0xFF && data[ip_start + 1] == 0x03 {
        ip_start += 2;
        if data.len() < ip_start + 1 {
            return None;
        }
    }

    // Protocol field may be 2 bytes (0x0021 for IPv4) or compressed to 1 byte (0x21, PFC).
    if (data[ip_start] & 0x01) == 0x01 {
        if data[ip_start] != 0x21 {
            return None;
        }
        ip_start += 1;
    } else {
        if data.len() < ip_start + 2 {
            return None;
        }
        let ppp_protocol = u16::from_be_bytes([data[ip_start], data[ip_start + 1]]);
        if ppp_protocol != 0x0021 {
            return None;
        }
        ip_start += 2;
    }

    if is_valid_ipv4_header_offset(data, ip_start) {
        Some(ip_start)
    } else {
        None
    }
}

#[inline(always)]
pub(super) fn parse_llc_snap_ipv4_payload_offset(data: &[u8], llc_start: usize) -> Option<usize> {
    // LLC + SNAP header:
    // [DSAP=0xAA][SSAP=0xAA][CTRL=0x03][OUI(3)][EtherType(2)]
    if data.len() < llc_start + 8 {
        return None;
    }

    if data[llc_start] != 0xAA || data[llc_start + 1] != 0xAA || data[llc_start + 2] != 0x03 {
        return None;
    }

    let snap_ethertype = u16::from_be_bytes([data[llc_start + 6], data[llc_start + 7]]);
    if snap_ethertype != 0x0800 {
        return None;
    }

    let ip_start = llc_start + 8;
    if is_valid_ipv4_header_offset(data, ip_start) {
        Some(ip_start)
    } else {
        None
    }
}

#[inline(always)]
pub(super) fn parse_ipv4_header_offset(data: &[u8]) -> Option<usize> {
    if data.len() >= 14 {
        let mut ip_start = 14usize;
        let mut ethertype = u16::from_be_bytes([data[12], data[13]]);

        // Support one or two VLAN tags:
        // - 0x8100: IEEE 802.1Q
        // - 0x88A8: IEEE 802.1ad (Q-in-Q outer)
        // - 0x9100: Provider bridging variant used by some NIC/driver stacks
        for _ in 0..2 {
            if ethertype == 0x8100 || ethertype == 0x88A8 || ethertype == 0x9100 {
                if data.len() < ip_start + 4 {
                    return None;
                }
                ethertype = u16::from_be_bytes([data[ip_start + 2], data[ip_start + 3]]);
                ip_start += 4;
            } else {
                break;
            }
        }

        if ethertype == 0x8864 {
            // PPPoE session frame:
            // [PPPoE header: 6 bytes][PPP payload...]
            // PPP payload may include:
            // - [0x00, 0x21, <IPv4...>] (standard protocol field)
            // - [0x21, <IPv4...>] (protocol field compression/PFC)
            // Note: Address/Control bytes (0xFF, 0x03) are not valid in PPPoE
            // per RFC 2516, but the shared parser below tolerates them safely.
            if data.len() < ip_start + 6 {
                return None;
            }
            return parse_ppp_ipv4_payload_offset(data, ip_start + 6);
        } else if ethertype <= 1500 {
            // IEEE 802.3 length field + LLC/SNAP encapsulation.
            // Seen on some wireless/virtual adapters where IPv4 is carried via
            // SNAP rather than Ethernet-II EtherType framing.
            if let Some(offset) = parse_llc_snap_ipv4_payload_offset(data, ip_start) {
                return Some(offset);
            }
            ip_start = usize::MAX;
        } else if ethertype != 0x0800 {
            ip_start = usize::MAX;
        }

        if ip_start != usize::MAX && is_valid_ipv4_header_offset(data, ip_start) {
            return Some(ip_start);
        }
    }

    // PPP frame formats seen on WAN miniport adapters:
    //  - [0x00, 0x21, <IPv4...>] (protocol field only)
    //  - [0x21, <IPv4...>] (protocol field compression/PFC)
    //  - [0xFF, 0x03, ...] with/without protocol field compression.
    if let Some(ip_start) = parse_ppp_ipv4_payload_offset(data, 0) {
        return Some(ip_start);
    }

    if looks_like_raw_ipv4_packet(data) {
        return Some(0);
    }

    None
}

#[inline(always)]
pub(super) fn parse_ipv4_dst_ip(data: &[u8]) -> Option<Ipv4Addr> {
    let ip_start = parse_ipv4_header_offset(data)?;
    Some(Ipv4Addr::new(
        data[ip_start + 16],
        data[ip_start + 17],
        data[ip_start + 18],
        data[ip_start + 19],
    ))
}

/// Parse ports from packet (returns src_port, dst_port)
#[inline(always)]
pub(super) fn parse_ports(data: &[u8]) -> Option<(u16, u16)> {
    let ip_start = parse_ipv4_header_offset(data)?;
    let ihl = ((data[ip_start] & 0xF) as usize) * 4;
    if ihl < 20 {
        return None;
    }

    // Check protocol (TCP=6, UDP=17)
    let protocol = data[ip_start + 9];
    if protocol != 6 && protocol != 17 {
        return None;
    }

    // Parse transport header
    let transport_start = ip_start + ihl;
    if data.len() < transport_start + 4 {
        return None;
    }

    let src_port = u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
    let dst_port = u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);

    Some((src_port, dst_port))
}

#[inline(always)]
pub(super) fn parse_non_initial_fragment_hash(data: &[u8]) -> Option<u32> {
    let ip_start = parse_ipv4_header_offset(data)?;
    let ihl = ((data[ip_start] & 0xF) as usize) * 4;
    if ihl < 20 {
        return None;
    }

    let protocol = data[ip_start + 9];
    if protocol != 6 && protocol != 17 {
        return None;
    }

    let fragment_bits = u16::from_be_bytes([data[ip_start + 6], data[ip_start + 7]]);
    let fragment_offset = fragment_bits & 0x1FFF;
    if fragment_offset == 0 {
        return None;
    }

    let packet_id = u16::from_be_bytes([data[ip_start + 4], data[ip_start + 5]]) as u32;
    let src_ip = u32::from_be_bytes([
        data[ip_start + 12],
        data[ip_start + 13],
        data[ip_start + 14],
        data[ip_start + 15],
    ]);
    let dst_ip = u32::from_be_bytes([
        data[ip_start + 16],
        data[ip_start + 17],
        data[ip_start + 18],
        data[ip_start + 19],
    ]);

    Some(
        src_ip
            ^ dst_ip.rotate_left(7)
            ^ packet_id.rotate_left(16)
            ^ ((fragment_offset as u32) << 3)
            ^ (protocol as u32),
    )
}

#[inline(always)]
pub(super) fn select_worker_id_for_outbound_packet(
    data: &[u8],
    num_workers: usize,
) -> Option<usize> {
    if num_workers == 0 {
        return None;
    }

    if let Some((src_port, _dst_port)) = parse_ports(data) {
        return Some((src_port as usize) % num_workers);
    }

    parse_non_initial_fragment_hash(data).map(|hash| (hash as usize) % num_workers)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueueFullAction {
    Bypass,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AutoRoutingPacketAction {
    Pass,
    Hold,
}

pub(super) const ROBLOX_GAME_SERVER_PORT_START: u16 = 49152;

#[derive(Default)]
pub(super) struct AdapterSelectionLog {
    entries: std::collections::HashMap<Ipv4Addr, (u32, String, bool, std::time::Instant)>,
}

impl AdapterSelectionLog {
    const CAPACITY: usize = 64;
    const REPEAT_AFTER: std::time::Duration = std::time::Duration::from_secs(300);

    fn should_log(
        &mut self,
        ip: Ipv4Addr,
        index: u32,
        source: &str,
        p2p: bool,
        now: std::time::Instant,
    ) -> bool {
        if let Some((old_index, old_source, old_p2p, at)) = self.entries.get(&ip)
            && *old_index == index
            && old_source == source
            && *old_p2p == p2p
            && now.duration_since(*at) < Self::REPEAT_AFTER
        {
            return false;
        }
        if !self.entries.contains_key(&ip)
            && self.entries.len() >= Self::CAPACITY
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.3)
                .map(|(ip, _)| *ip)
        {
            self.entries.remove(&oldest);
        }
        self.entries
            .insert(ip, (index, source.to_owned(), p2p, now));
        true
    }
}

/// Emit the adapter-selection line only when the answer differs from last time.
///
/// Re-logs unchanged state every few minutes so a long session still shows the
/// route is being evaluated, without one message swamping the file.
pub(super) fn log_adapter_selection_if_changed(
    ip: std::net::Ipv4Addr,
    if_index: u32,
    source: &str,
    point_to_point: bool,
) {
    use std::sync::{Mutex, OnceLock};
    static LAST: OnceLock<Mutex<AdapterSelectionLog>> = OnceLock::new();
    let should_log = LAST
        .get_or_init(|| Mutex::new(AdapterSelectionLog::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .should_log(
            ip,
            if_index,
            source,
            point_to_point,
            std::time::Instant::now(),
        );

    if should_log {
        log::info!(
            "Active internet adapter selected via GetBestInterfaceEx ({ip}): if_index {if_index}, source={source}, point_to_point={point_to_point}"
        );
    }
}

#[cfg(test)]
mod adapter_selection_log_tests {
    use super::*;

    #[test]
    fn alternating_destinations_do_not_repeat_unchanged_selections() {
        let mut log = AdapterSelectionLog::default();
        let now = std::time::Instant::now();
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);
        assert!(log.should_log(first, 3, "native", false, now));
        assert!(log.should_log(second, 3, "native", false, now));
        for _ in 0..1000 {
            assert!(!log.should_log(first, 3, "native", false, now));
            assert!(!log.should_log(second, 3, "native", false, now));
        }
        assert!(log.should_log(first, 4, "native", false, now));
        assert!(log.should_log(first, 4, "fallback", false, now));
        assert!(log.should_log(first, 4, "fallback", true, now));
        assert!(log.should_log(
            second,
            3,
            "native",
            false,
            now + AdapterSelectionLog::REPEAT_AFTER
        ));
    }

    #[test]
    fn destination_history_is_bounded() {
        let mut log = AdapterSelectionLog::default();
        let now = std::time::Instant::now();
        for n in 0..1000_u32 {
            log.should_log(
                Ipv4Addr::from(n),
                3,
                "native",
                false,
                now + std::time::Duration::from_secs(n.into()),
            );
            assert!(log.entries.len() <= AdapterSelectionLog::CAPACITY);
        }
        assert!(log.entries.contains_key(&Ipv4Addr::from(999)));
        assert!(!log.entries.contains_key(&Ipv4Addr::from(0)));
    }
}

/// Roblox voice (WebRTC STUN/TURN) rides this port.
pub(super) const ROBLOX_VOICE_PORT: u16 = 3478;

/// `(src_ip, src_port, dst_ip, dst_port)` when a packet belongs to a Roblox
/// voice flow. Matches on either endpoint, so the same helper covers an
/// outbound attempt and the reply coming back.
///
/// Call sites log this unsampled and without dedupe, on purpose. Voice gives up
/// after roughly four STUN attempts inside one second, so anything that eats
/// those few packets kills the mic for an entire session while the game, which
/// retries for minutes, still looks perfectly healthy. Every other diagnostic
/// here either samples or dedupes by destination, which is why the failure
/// stayed invisible across several investigations: the packets that matter were
/// always the ones being filtered out of the log.
pub(super) fn voice_flow_endpoints(data: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16)> {
    let ip_start = parse_ipv4_header_offset(data)?;
    let ihl = ((data[ip_start] & 0x0F) as usize) * 4;
    if ihl < 20 || data[ip_start + 9] != 17 {
        return None;
    }

    // Non-initial fragments carry no ports to match on.
    let fragment_bits = u16::from_be_bytes([data[ip_start + 6], data[ip_start + 7]]);
    if (fragment_bits & 0x1FFF) != 0 {
        return None;
    }

    let transport_start = ip_start + ihl;
    if data.len() < transport_start + 4 {
        return None;
    }

    let src_port = u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
    let dst_port = u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
    if src_port != ROBLOX_VOICE_PORT && dst_port != ROBLOX_VOICE_PORT {
        return None;
    }

    let src_ip = Ipv4Addr::new(
        data[ip_start + 12],
        data[ip_start + 13],
        data[ip_start + 14],
        data[ip_start + 15],
    );
    let dst_ip = Ipv4Addr::new(
        data[ip_start + 16],
        data[ip_start + 17],
        data[ip_start + 18],
        data[ip_start + 19],
    );
    Some((src_ip, src_port, dst_ip, dst_port))
}

#[inline(always)]
pub(super) fn is_ipv4_fragment(data: &[u8]) -> bool {
    let ip_start = match parse_ipv4_header_offset(data) {
        Some(offset) => offset,
        None => return false,
    };

    let fragment_bits = u16::from_be_bytes([data[ip_start + 6], data[ip_start + 7]]);
    (fragment_bits & 0x2000) != 0 || (fragment_bits & 0x1FFF) != 0
}

#[inline(always)]
pub(super) fn queue_overflow_action(mode: QueueOverflowMode, data: &[u8]) -> QueueFullAction {
    match mode {
        QueueOverflowMode::Drop => QueueFullAction::Drop,
        QueueOverflowMode::Bypass => {
            let Some(ip_start) = parse_ipv4_header_offset(data) else {
                return QueueFullAction::Drop;
            };
            // These packets have already been assigned to the relay. Sending
            // a TCP SYN direct then relaying its retry/ACK changes the source
            // midway through the handshake; doing it to an active TCP flow
            // can reset it. Let TCP retransmit on its captured path instead.
            if data[ip_start + 9] != 17 || is_ipv4_fragment(data) {
                return QueueFullAction::Drop;
            }
            let dst = Ipv4Addr::new(
                data[ip_start + 16],
                data[ip_start + 17],
                data[ip_start + 18],
                data[ip_start + 19],
            );
            if crate::vpn::cloud_game_routes::is_cloud_game_ip(dst) {
                return QueueFullAction::Drop;
            }
            let transport = ip_start + usize::from(data[ip_start] & 0x0f) * 4;
            let Some(port) = data.get(transport + 2..transport + 4) else {
                return QueueFullAction::Drop;
            };
            let port = u16::from_be_bytes([port[0], port[1]]);
            // These are already captured packets, not a new eligibility rule.
            // Sending a game's first handshake direct under pressure and its
            // next packet via the relay commits two different source addresses.
            // Keep gameplay/STUN/voice on the captured path so it can retry.
            if crate::vpn::process_cache::is_likely_gameplay_udp(dst, port, Protocol::Udp)
                || (!matches!(port, 53 | 443) && crate::vpn::game_destination::contains(dst))
            {
                return QueueFullAction::Drop;
            }
            QueueFullAction::Bypass
        }
    }
}

#[inline(always)]
pub(super) fn auto_routing_candidate_dst_ip(data: &[u8]) -> Option<Ipv4Addr> {
    let ip_start = parse_ipv4_header_offset(data)?;
    let ihl = ((data[ip_start] & 0x0F) as usize) * 4;
    if ihl < 20 {
        return None;
    }

    let dst_ip = Ipv4Addr::new(
        data[ip_start + 16],
        data[ip_start + 17],
        data[ip_start + 18],
        data[ip_start + 19],
    );
    if !is_roblox_game_server_ip(dst_ip) {
        return None;
    }

    let fragment_bits = u16::from_be_bytes([data[ip_start + 6], data[ip_start + 7]]);
    if (fragment_bits & 0x1FFF) != 0 {
        return None;
    }

    if data[ip_start + 9] != 17 {
        return None;
    }

    let transport_start = ip_start + ihl;
    if data.len() < transport_start + 4 {
        return None;
    }

    let dst_port = u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
    if dst_port < ROBLOX_GAME_SERVER_PORT_START {
        return None;
    }

    Some(dst_ip)
}

/// Apply the auto-routing hold gate for packets that could otherwise escape.
///
/// `evaluate_new_server` should be true only after the packet has been classified as
/// tunnel-eligible (including whitelist bypass). Pending lookups are honored for every
/// packet to the destination, which catches fragments and queue-overflow races without
/// starting lookups for unrelated traffic.
#[inline(always)]
pub(super) fn auto_routing_packet_action(
    data: &[u8],
    auto_router: Option<&Arc<crate::vpn::auto_routing::AutoRouter>>,
    evaluate_new_server: bool,
) -> AutoRoutingPacketAction {
    let Some(auto_router) = auto_router else {
        return AutoRoutingPacketAction::Pass;
    };
    let Some(dst_ip) = parse_ipv4_dst_ip(data) else {
        return AutoRoutingPacketAction::Pass;
    };
    if !is_roblox_game_server_ip(dst_ip) {
        return AutoRoutingPacketAction::Pass;
    }

    if auto_router.is_lookup_pending(dst_ip) {
        return AutoRoutingPacketAction::Hold;
    }

    if evaluate_new_server && auto_routing_candidate_dst_ip(data) == Some(dst_ip) {
        auto_router.evaluate_game_server(dst_ip);
        if auto_router.is_lookup_pending(dst_ip) {
            return AutoRoutingPacketAction::Hold;
        }
    }

    AutoRoutingPacketAction::Pass
}

/// Per-reader cache of UDP ownership hints and captured TCP connections.
#[derive(Clone, Copy, Debug)]
pub(super) enum InlineCacheEntry {
    Udp,
    Tcp {
        initial_sequence: u32,
        captured_at: Instant,
    },
}

// A captured TCP connection is identified by its key and initial sequence.
// The timestamp is only evidence for safe retirement, not a new flow identity.
impl PartialEq for InlineCacheEntry {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Udp, Self::Udp) => true,
            (
                Self::Tcp {
                    initial_sequence: left,
                    ..
                },
                Self::Tcp {
                    initial_sequence: right,
                    ..
                },
            ) => left == right,
            _ => false,
        }
    }
}
impl Eq for InlineCacheEntry {}

impl InlineCacheEntry {
    pub(super) fn tcp(initial_sequence: u32) -> Self {
        Self::Tcp {
            initial_sequence,
            captured_at: Instant::now(),
        }
    }

    fn initial_sequence(self) -> Option<u32> {
        match self {
            Self::Tcp {
                initial_sequence, ..
            } => Some(initial_sequence),
            Self::Udp => None,
        }
    }

    fn new_capture(protocol: Protocol, syn_sequence: Option<u32>) -> Option<Self> {
        match protocol {
            Protocol::Tcp => syn_sequence.map(Self::tcp),
            Protocol::Udp => Some(Self::Udp),
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) enum InlineCacheKey {
    // UDP entries cache process ownership, not a destination's routing choice.
    Udp(Ipv4Addr, u16),
    // TCP entries record a captured SYN. A local port alone cannot identify
    // the connection: Windows can reuse it with different remote endpoints.
    Tcp(Ipv4Addr, u16, Ipv4Addr, u16),
}

pub(super) type InlineCache = ahash::AHashMap<InlineCacheKey, InlineCacheEntry>;
pub(super) const MAX_INLINE_CACHE_ENTRIES: usize = 10_000;
pub(super) type FragmentKey = (Ipv4Addr, Ipv4Addr, u16, Protocol);

pub(super) fn prune_inline_cache_on_snapshot_refresh(
    inline_cache: &mut InlineCache,
    snapshot: &ProcessSnapshot,
) {
    inline_cache.retain(|key, entry| {
        let (
            InlineCacheKey::Tcp(local_ip, local_port, remote_ip, remote_port),
            InlineCacheEntry::Tcp { captured_at, .. },
        ) = (key, entry)
        else {
            return false; // UDP ownership must follow the latest process snapshot.
        };
        let Some(observed_at) = snapshot.owner_table_started_at else {
            return true;
        };
        if observed_at <= *captured_at {
            return true; // The query started before this SYN was captured.
        }
        // Keep every live/half-closed/TIME_WAIT socket, even if its PID is zero
        // or no longer in tunnel scope. Only confirmed absence permits reuse.
        snapshot.connections.contains_key(&ConnectionKey::tcp(
            *local_ip,
            *local_port,
            *remote_ip,
            *remote_port,
        ))
    });
}

pub(super) fn process_name_in_tunnel_scope(name: &str, snapshot: &ProcessSnapshot) -> bool {
    let name_lower = name.to_lowercase();
    process_name_matches_any_tunnel_app(&name_lower, &snapshot.tunnel_apps)
}

pub(super) fn process_name_stem_lower(name: &str) -> String {
    let file_name = name.rsplit(['\\', '/']).next().unwrap_or(name).trim();
    let lower = file_name.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .unwrap_or(lower.as_str())
        .to_string()
}

pub(super) fn process_name_in_browser_http_scope(name: &str) -> bool {
    matches!(
        process_name_stem_lower(name).as_str(),
        "arc"
            | "brave"
            | "chrome"
            | "chromium"
            | "firefox"
            | "msedge"
            | "opera"
            | "opera_gx"
            | "operagx"
            | "vivaldi"
    )
}

pub(super) fn tcp_owner_scope_match<P>(
    pid: u32,
    snapshot: &ProcessSnapshot,
    process_name_lookup: &P,
) -> (bool, bool)
where
    P: Fn(u32) -> Option<String>,
{
    if snapshot.is_tunnel_pid_public(pid) {
        return (true, false);
    }

    if let Some(name) = snapshot.pid_names.get(&pid) {
        return (
            process_name_in_tunnel_scope(name, snapshot),
            process_name_in_browser_http_scope(name),
        );
    }

    let name = process_name_lookup(pid);
    let Some(name) = name.as_deref() else {
        return (false, false);
    };

    (
        process_name_in_tunnel_scope(name, snapshot),
        process_name_in_browser_http_scope(name),
    )
}

/// Debug counters for inline cache diagnostics
#[allow(dead_code)]
pub(super) struct InlineCacheStats {
    snapshot_hits: u64,
    inline_cache_hits: u64,
    syscall_lookups: u64,
    syscall_tunneled: u64,
    syscall_bypassed: u64,
    connection_not_found: u64,
}

/// Inline lookup with per-worker caching
///
/// For cache misses from the snapshot, this does a GetExtendedTcpTable lookup
/// and caches the result. This way, only the FIRST packet of a new connection
/// incurs the syscall overhead - subsequent packets use the inline cache.
/// The launch-critical Roblox settings hosts must never ride the relay, but
/// that guard is keyed by the IPs pinned at connect time. When the pin for one
/// of those hosts failed (DoH outage, slow probe) — or system DNS handed the
/// bootstrapper a shared CDN edge pinned as active for another Roblox host —
/// its HTTPS flow still ends up relayed. The TLS ClientHello of that relayed
/// flow names the real destination: record the IP as direct-only so the
/// bootstrapper's NEXT connection goes direct. The current flow keeps its
/// relay route; half-moving an established TCP connection would break it.
pub(super) fn maybe_learn_direct_only_destination(
    data: &[u8],
    ip_start: usize,
    transport_start: usize,
    dst_ip: Ipv4Addr,
) {
    let Some(payload) = tcp_payload(data, ip_start, transport_start) else {
        return;
    };
    if !crate::roblox_proxy::tls_sni::looks_like_client_hello(payload) {
        return;
    }
    let Some(server_name) = crate::roblox_proxy::tls_sni::parse_client_hello_sni(payload) else {
        return;
    };
    if crate::roblox_proxy::hosts::learn_direct_only_bootstrap_ip(server_name, dst_ip) {
        log::info!(
            "Route Assist: learned launch-critical settings host {server_name} at {dst_ip} \
             from a relayed flow's SNI; new connections to it will go direct"
        );
    }
}

/// TCP payload of `data` (an Ethernet+IPv4+TCP frame), or `None` when the
/// frame has no data bytes past the TCP header.
///
/// Bounded by the IPv4 total length, not the capture buffer, so Ethernet
/// trailer/padding bytes can never be misread as TLS payload. A frame whose
/// declared length is truncated or inconsistent yields `None`.
pub(super) fn tcp_payload(data: &[u8], ip_start: usize, transport_start: usize) -> Option<&[u8]> {
    let total_len =
        u16::from_be_bytes([*data.get(ip_start + 2)?, *data.get(ip_start + 3)?]) as usize;
    let ip_end = ip_start.checked_add(total_len)?;
    if ip_end > data.len() {
        return None;
    }

    let header_len = ((*data.get(transport_start + 12)? >> 4) as usize) * 4;
    if header_len < 20 {
        return None;
    }
    let payload_start = transport_start.checked_add(header_len)?;
    if payload_start >= ip_end {
        return None;
    }
    data.get(payload_start..ip_end)
}

#[inline]
pub(super) fn record_roblox_auth_route(
    trace: &mut crate::vpn::bypass_diag::RobloxAuthTrace,
    ip: &[u8],
    relay_selected: bool,
) {
    // IPv4 HTTPS only. Later fragments do not contain a TCP header.
    let Some(header) = ip.get(..20) else {
        return;
    };
    if u16::from_be_bytes([header[6], header[7]]) & 0x1FFF != 0 {
        return;
    }
    let ihl = usize::from(header[0] & 0x0F) * 4;
    if ihl < 20 {
        return;
    }
    let Some([src_high, src_low, 0x01, 0xBB]) = ip.get(ihl..ihl + 4) else {
        return;
    };
    if let Some(payload) = tcp_payload(ip, 0, ihl) {
        let dst = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
        trace.record_client_hello(
            payload,
            dst,
            u16::from_be_bytes([*src_high, *src_low]),
            relay_selected,
        );
    }
}

/// Direction of a packet for tunnel-process flow accounting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum FlowAccountingDirection {
    Outbound,
    Inbound,
}

/// Check whether a packet belongs to a flow owned by a tunnel process, for
/// throughput accounting only — never for routing. Outbound packets match on
/// the source port, inbound packets on the destination port, against the
/// snapshot's tunnel-owned UDP/TCP port sets.
///
/// This lets the UI throughput graph include game traffic that SwiftTunnel
/// classified but did not relay (TCP without Route Assist, whitelisted-region
/// bypass), which previously made the graph read zero while the game was
/// visibly online.
///
/// Kept deliberately cheap: it runs on the reader hot path for bypassed and
/// inbound packets, so it bails out before parsing anything when no tunnel
/// process owns any ports (game not running).
pub(super) fn packet_is_tunnel_process_flow(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    direction: FlowAccountingDirection,
) -> bool {
    if snapshot.tunnel_udp_ports.is_empty() && snapshot.tunnel_tcp_ports.is_empty() {
        return false;
    }

    let Some(ip_start) = parse_ipv4_header_offset(data) else {
        return false;
    };
    if data.len() < ip_start + 20 {
        return false;
    }
    let ihl = ((data[ip_start] & 0xF) as usize) * 4;
    if ihl < 20 {
        return false;
    }

    // Non-initial fragments carry no transport ports.
    let fragment_bits = u16::from_be_bytes([data[ip_start + 6], data[ip_start + 7]]);
    if (fragment_bits & 0x1FFF) != 0 {
        return false;
    }

    let ports = match data[ip_start + 9] {
        6 => &snapshot.tunnel_tcp_ports,
        17 => &snapshot.tunnel_udp_ports,
        _ => return false,
    };
    if ports.is_empty() {
        return false;
    }

    let transport_start = ip_start + ihl;
    // The local endpoint is the source port on outbound packets and the
    // destination port on inbound packets.
    let local_port_offset = match direction {
        FlowAccountingDirection::Outbound => transport_start,
        FlowAccountingDirection::Inbound => transport_start + 2,
    };
    let Some(port_bytes) = data.get(local_port_offset..local_port_offset + 2) else {
        return false;
    };
    let local_port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);

    ports.contains(&local_port)
}

#[allow(dead_code)]
pub(super) fn should_route_to_vpn_with_inline_cache(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    inline_cache: &mut InlineCache,
    api_tunneling: bool,
) -> bool {
    should_route_to_vpn_with_routing_flags(data, snapshot, inline_cache, api_tunneling, true)
}

#[inline(always)]
pub(super) fn should_relay_udp_for_mode(
    dst_ip: Ipv4Addr,
    dst_port: u16,
    protocol: Protocol,
    full_country_ban_routing: bool,
) -> bool {
    if protocol != Protocol::Udp {
        return false;
    }

    if full_country_ban_routing {
        return crate::vpn::process_cache::is_likely_game_traffic(dst_port, protocol, false);
    }

    crate::vpn::process_cache::is_likely_gameplay_udp(dst_ip, dst_port, protocol)
        || (dst_port != crate::vpn::process_cache::DNS_PORT
            && dst_port != 443
            && crate::vpn::game_destination::contains(dst_ip))
}

pub(super) fn should_route_to_vpn_with_routing_flags(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    inline_cache: &mut InlineCache,
    api_tunneling: bool,
    udp_tunneling: bool,
) -> bool {
    should_route_to_vpn_with_routing_flags_and_tcp_owner_lookup(
        data,
        snapshot,
        inline_cache,
        api_tunneling,
        udp_tunneling,
        |local_ip, local_port| {
            // Parse the remote endpoint only when the slow owner lookup is
            // needed. Established flows keep their existing O(1) cache path.
            let (remote_ip, remote_port) = tcp_packet_remote_endpoint(data)?;
            lookup_tcp_owner_pid(local_ip, local_port, remote_ip, remote_port)
        },
    )
}

#[allow(dead_code)]
pub(super) fn should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup<F>(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    inline_cache: &mut InlineCache,
    api_tunneling: bool,
    tcp_owner_lookup: F,
) -> bool
where
    F: Fn(Ipv4Addr, u16) -> Option<u32>,
{
    should_route_to_vpn_with_routing_flags_and_tcp_owner_lookup(
        data,
        snapshot,
        inline_cache,
        api_tunneling,
        true,
        tcp_owner_lookup,
    )
}

pub(super) fn should_route_to_vpn_with_routing_flags_and_tcp_owner_lookup<F>(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    inline_cache: &mut InlineCache,
    api_tunneling: bool,
    udp_tunneling: bool,
    tcp_owner_lookup: F,
) -> bool
where
    F: Fn(Ipv4Addr, u16) -> Option<u32>,
{
    should_route_to_vpn_with_routing_flags_and_tcp_owner_process_lookup(
        data,
        snapshot,
        inline_cache,
        api_tunneling,
        udp_tunneling,
        tcp_owner_lookup,
        lookup_process_name_by_pid,
    )
}

#[allow(dead_code)]
pub(super) fn should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup<F, P>(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    inline_cache: &mut InlineCache,
    api_tunneling: bool,
    tcp_owner_lookup: F,
    process_name_lookup: P,
) -> bool
where
    F: Fn(Ipv4Addr, u16) -> Option<u32>,
    P: Fn(u32) -> Option<String>,
{
    should_route_to_vpn_with_routing_flags_and_tcp_owner_process_lookup(
        data,
        snapshot,
        inline_cache,
        api_tunneling,
        true,
        tcp_owner_lookup,
        process_name_lookup,
    )
}

pub(super) fn should_route_to_vpn_with_routing_flags_and_tcp_owner_process_lookup<F, P>(
    data: &[u8],
    snapshot: &ProcessSnapshot,
    inline_cache: &mut InlineCache,
    api_tunneling: bool,
    udp_tunneling: bool,
    tcp_owner_lookup: F,
    process_name_lookup: P,
) -> bool
where
    F: Fn(Ipv4Addr, u16) -> Option<u32>,
    P: Fn(u32) -> Option<String>,
{
    // Thread-local counters for debugging
    thread_local! {
        static TOTAL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static SNAPSHOT_HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static SNAPSHOT_MISSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static INLINE_HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static PORT_FALLBACK_HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static TCP_API_SPECULATIVE_HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static SPECULATIVE_MISSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static FRAGMENT_CACHE_HITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static FRAGMENT_BYPASS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static FRAGMENT_DECISIONS: std::cell::RefCell<std::collections::HashMap<FragmentKey, bool>>
            = std::cell::RefCell::new(std::collections::HashMap::new());
        static LAST_LOG: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    }

    let total = TOTAL.with(|c| {
        let n = c.get();
        c.set(n + 1);
        n
    });

    let ip_start = match parse_ipv4_header_offset(data) {
        Some(offset) => offset,
        None => return false,
    };

    // Parse IP header
    let ihl = ((data[ip_start] & 0xF) as usize) * 4;
    if ihl < 20 {
        return false;
    }
    let protocol_num = data[ip_start + 9];

    let protocol = match protocol_num {
        6 => Protocol::Tcp,
        17 if udp_tunneling => Protocol::Udp,
        17 => return false,
        _ => return false,
    };

    let src_ip = Ipv4Addr::new(
        data[ip_start + 12],
        data[ip_start + 13],
        data[ip_start + 14],
        data[ip_start + 15],
    );

    // Parse destination IP (for V2 routing)
    let dst_ip = Ipv4Addr::new(
        data[ip_start + 16],
        data[ip_start + 17],
        data[ip_start + 18],
        data[ip_start + 19],
    );

    let fragment_bits = u16::from_be_bytes([data[ip_start + 6], data[ip_start + 7]]);
    let more_fragments = (fragment_bits & 0x2000) != 0;
    let fragment_offset = fragment_bits & 0x1FFF;
    let packet_id = u16::from_be_bytes([data[ip_start + 4], data[ip_start + 5]]);
    let fragment_key = (src_ip, dst_ip, packet_id, protocol);

    // Non-initial TCP/UDP fragments do not carry transport ports. Reuse the first
    // fragment decision when available to keep the whole datagram consistent.
    if fragment_offset > 0 {
        let cached = FRAGMENT_DECISIONS.with(|cache| {
            let mut cache = cache.borrow_mut();
            let decision = cache.get(&fragment_key).copied();
            if decision.is_some() && !more_fragments {
                cache.remove(&fragment_key);
            }
            decision
        });

        if let Some(result) = cached {
            FRAGMENT_CACHE_HITS.with(|c| c.set(c.get() + 1));
            return result;
        }

        FRAGMENT_BYPASS.with(|c| c.set(c.get() + 1));
        return false;
    }

    // Parse transport header
    let transport_start = ip_start + ihl;
    if data.len() < transport_start + 4 {
        return false;
    }

    let src_port = u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
    let dst_port = u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
    let tcp_flags = if protocol == Protocol::Tcp && data.len() > transport_start + 13 {
        Some(data[transport_start + 13])
    } else {
        None
    };
    let is_tcp_initial_syn =
        tcp_flags.is_some_and(|flags| (flags & 0x02) != 0 && (flags & 0x10) == 0);
    let tcp_syn_sequence = if is_tcp_initial_syn {
        data.get(transport_start + 4..transport_start + 8)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(u32::from_be_bytes)
    } else {
        None
    };
    let cache_key = match protocol {
        Protocol::Udp => InlineCacheKey::Udp(src_ip, src_port),
        Protocol::Tcp => InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port),
    };

    let is_full_country_ban_routing =
        crate::roblox_proxy::hosts::is_country_ban_bypass_routing_active();

    // Country Ban only drags Roblox web and asset TCP through the relay while
    // DPI evasion is unconfirmed. Once GoodbyeDPI reports a working mode that
    // traffic goes direct, because it is the bulk of the bytes and the relay is
    // sized for gameplay. Gameplay UDP is deliberately not part of this: it
    // relays either way, since that is the whole point of the tunnel.
    let country_ban_relays_web =
        is_full_country_ban_routing && !crate::roblox_proxy::hosts::is_dpi_evasion_confirmed();

    // A launch-critical settings host or asset/CDN host (e.g. *.rbxcdn.com) that
    // must stay DIRECT under Route Assist. For a known tunnel app,
    // is_likely_game_traffic would otherwise relay all TCP, so honor the direct
    // set here too; otherwise Route Assist relays textures/avatar-clothing
    // fetches and they load slowly. Full Country Ban is deliberately excluded:
    // in that mode Roblox web/asset TCP is the bypass path.
    // These are deliberately NOT cached as Active below, so the flow is direct
    // from its SYN and is never half-moved onto the relay mid-connection.
    let dst_is_direct_tcp = protocol == Protocol::Tcp
        && !is_full_country_ban_routing
        && crate::roblox_proxy::hosts::is_direct_only_bootstrap_ip(dst_ip);
    let is_route_assist_control_tcp_dst = protocol == Protocol::Tcp
        && api_tunneling
        && matches!(dst_port, 80 | 443)
        && !dst_is_direct_tcp
        && crate::roblox_proxy::hosts::is_active_bootstrap_ip(dst_ip);

    // Phase 1: Check snapshot cache (fast path, O(1))
    //
    // IMPORTANT: This is process-based only. Destination-based speculative tunneling
    // is handled below so we can seed the inline cache for game-server hits.
    let (snapshot_tunnel_hit, known_other_udp) = if protocol == Protocol::Udp {
        // Resolve ownership once. A shared port on another interface must not
        // override this packet's exact owner, or its wildcard-bound owner.
        let owner = snapshot
            .connections
            .get(&ConnectionKey::new(src_ip, src_port, Protocol::Udp))
            .or_else(|| {
                snapshot.connections.get(&ConnectionKey::new(
                    Ipv4Addr::UNSPECIFIED,
                    src_port,
                    Protocol::Udp,
                ))
            })
            .copied();
        let in_scope = owner.is_some_and(|pid| snapshot.is_tunnel_pid_public(pid));
        let known_other =
            !in_scope && owner.is_some_and(|pid| snapshot.pid_names.contains_key(&pid));
        let country_ban_browser = known_other
            && country_ban_relays_web
            && dst_port == 443
            && (crate::vpn::process_cache::is_game_server(dst_ip, dst_port, protocol, false)
                || crate::roblox_proxy::hosts::is_active_bootstrap_ip(dst_ip))
            && owner
                .and_then(|pid| snapshot.pid_names.get(&pid))
                .is_some_and(|name| process_name_in_browser_http_scope(name));
        (in_scope, known_other && !country_ban_browser)
    } else {
        (
            snapshot.should_tunnel_flow(src_ip, src_port, protocol, dst_ip, dst_port),
            false,
        )
    };
    if known_other_udp {
        // Invalidate old positive ownership and remember a direct decision for
        // all fragments. Unknown owners still reach the existing startup fallback.
        inline_cache.remove(&cache_key);
        if more_fragments {
            FRAGMENT_DECISIONS.with(|cache| {
                let mut cache = cache.borrow_mut();
                if cache.len() >= 4096 {
                    cache.clear();
                }
                cache.insert(fragment_key, false);
            });
        }
        return false;
    }
    if snapshot_tunnel_hit && protocol != Protocol::Tcp {
        SNAPSHOT_HITS.with(|c| c.set(c.get() + 1));
        let result = if protocol == Protocol::Udp {
            should_relay_udp_for_mode(dst_ip, dst_port, protocol, is_full_country_ban_routing)
        } else {
            crate::vpn::process_cache::is_likely_game_traffic(dst_port, protocol, api_tunneling)
        };
        if more_fragments {
            FRAGMENT_DECISIONS.with(|cache| {
                let mut cache = cache.borrow_mut();
                if cache.len() >= 4096 {
                    cache.clear();
                }
                cache.insert(fragment_key, result);
            });
        }
        return result;
    }
    if !snapshot_tunnel_hit {
        // Snapshot miss: process ownership was not established, so the remaining
        // phases (inline cache, port fallback, speculative) own the counter.
        SNAPSHOT_MISSES.with(|c| c.set(c.get() + 1));
    }
    // When snapshot_tunnel_hit is true for TCP+api_tunneling, the packet falls
    // through to the captured-SYN/inline-cache phases so those counters stay
    // mutually exclusive with SNAPSHOT_HITS.

    // Phase 2: Check per-worker inline cache (fast path, O(1))
    // UDP entries identify tunnel ownership; TCP entries identify one captured
    // connection, including its remote address and port.
    if let Some(entry) = inline_cache.get(&cache_key).copied() {
        let recycled_tcp_syn = protocol == Protocol::Tcp
            && is_tcp_initial_syn
            && entry.initial_sequence() != tcp_syn_sequence;
        if recycled_tcp_syn {
            inline_cache.remove(&cache_key);
        } else {
            INLINE_HITS.with(|c| c.set(c.get() + 1));
            let evict_after_route =
                protocol == Protocol::Tcp && tcp_flags.is_some_and(|flags| flags & 0x04 != 0);
            let result = if protocol == Protocol::Tcp {
                // A captured SYN commits this full tuple to the relay. DNS,
                // SNI and DPI hints, or API opt-out, can only affect new flows.
                // Re-evaluating them here changes the source mid-connection.
                true
            } else if protocol == Protocol::Udp {
                should_relay_udp_for_mode(dst_ip, dst_port, protocol, is_full_country_ban_routing)
            } else {
                crate::vpn::process_cache::is_likely_game_traffic(dst_port, protocol, api_tunneling)
                    && !dst_is_direct_tcp
            };
            if result && protocol == Protocol::Tcp && api_tunneling && dst_port == 443 {
                maybe_learn_direct_only_destination(data, ip_start, transport_start, dst_ip);
            }
            if evict_after_route {
                inline_cache.remove(&cache_key);
            }
            if more_fragments {
                FRAGMENT_DECISIONS.with(|cache| {
                    let mut cache = cache.borrow_mut();
                    if cache.len() >= 4096 {
                        cache.clear();
                    }
                    cache.insert(fragment_key, result);
                });
            }
            return result;
        }
    }

    // Phase 3: Port-level fallback for tunnel PIDs.
    // Handles cache misses caused by local IP representation drift while keeping
    // routing decision tied to known tunnel-owned ports.
    //
    // TCP is deliberately excluded here. Route Assist must see and MSS-clamp the
    // SYN before it owns a TCP flow; otherwise pre-existing Roblox HTTPS
    // connections can be half-moved into the relay and later dropped as
    // oversized packets.
    let mut is_tunnel_app = false;
    if protocol == Protocol::Udp && snapshot.should_tunnel_by_port_fallback(src_port, protocol) {
        is_tunnel_app = true;
        PORT_FALLBACK_HITS.with(|c| c.set(c.get() + 1));
    }

    // Cache the process check result for subsequent packets from this connection
    // Limit cache size to prevent unbounded growth
    //
    // CRITICAL FIX (v0.9.25): Only cache TRUE results, not FALSE results
    // This fixes the "inline cache poisoning" bug where:
    //   1. First UDP packet arrives before PID is in Windows UDP table
    //   2. lookup returns false (can't find PID)
    //   3. false gets cached
    //   4. All subsequent packets bypass VPN (cache hit returns false)
    //   5. User sees "Roblox detected" but traffic graph shows 0
    //
    // By only caching true results, we ensure that if a process wasn't found,
    // we keep trying on subsequent packets until it IS found.
    // Apply destination-based speculation if needed.
    let result = if !is_tunnel_app {
        // Phase 4: SPECULATIVE TUNNELING for first-packet guarantee
        // If destination is a known game server IP, tunnel it anyway even if we
        // couldn't identify the source process. This catches first packets sent
        // before the UDP table is populated (0.5-2ms race window).
        //
        // TCP speculation is allowed only when API tunneling is enabled and a
        // tunnel process is already known. This catches first SYNs for Roblox
        // API/teleport flows before the owner table publishes the source port.
        // Browser-owned HTTP(S) is allowed only for Roblox destinations so
        // login/account flows can share the selected relay without tunneling
        // unrelated browser traffic. Full Country Ban also needs an
        // owner-missing HTTPS fallback: when Windows has not published the
        // process owner yet, a blocked-country first SYN to a CDN/service edge
        // must prefer the relay over leaking direct and timing out.
        let has_tunnel_scope = !snapshot.tunnel_pids.is_empty() || !snapshot.tunnel_apps.is_empty();
        let can_speculate_tcp_api = protocol == Protocol::Tcp && api_tunneling && has_tunnel_scope;
        let is_tcp_api_bootstrap_syn =
            can_speculate_tcp_api && is_tcp_initial_syn && matches!(dst_port, 80 | 443);
        let is_route_assist_http_dst = can_speculate_tcp_api
            && is_tcp_initial_syn
            && matches!(dst_port, 80 | 443)
            && is_route_assist_control_tcp_dst;
        let is_full_country_ban_known_roblox_http_dst = can_speculate_tcp_api
            && is_tcp_initial_syn
            && matches!(dst_port, 80 | 443)
            && country_ban_relays_web
            && !dst_is_direct_tcp
            && (is_route_assist_control_tcp_dst
                || crate::vpn::process_cache::is_game_server(
                    dst_ip,
                    dst_port,
                    protocol,
                    api_tunneling,
                ));
        let is_full_country_ban_owner_missing_http_dst = can_speculate_tcp_api
            && is_tcp_initial_syn
            && matches!(dst_port, 80 | 443)
            && country_ban_relays_web
            && !dst_is_direct_tcp;
        // The owner lookup reads the whole TCP table (and may open the owning
        // process) on the reader thread, stalling every queued packet. Only do
        // it when the owner can change the decision: a Route Assist control
        // host, or Full Country Ban web traffic. Elsewhere the SYN stays
        // direct whoever owns it.
        let owner_can_change_decision =
            is_route_assist_http_dst || is_full_country_ban_owner_missing_http_dst;
        let tcp_api_bootstrap_owner =
            if is_tcp_api_bootstrap_syn && !snapshot_tunnel_hit && owner_can_change_decision {
                tcp_owner_lookup(src_ip, src_port)
            } else {
                None
            };
        let (tcp_api_bootstrap_owned_by_tunnel, tcp_api_bootstrap_owned_by_browser) =
            if is_tcp_api_bootstrap_syn && snapshot_tunnel_hit {
                (true, false)
            } else {
                tcp_api_bootstrap_owner
                    .map(|pid| tcp_owner_scope_match(pid, snapshot, &process_name_lookup))
                    .unwrap_or((false, false))
            };
        let tcp_api_bootstrap_owned_by_browser_route_assist =
            tcp_api_bootstrap_owned_by_browser && is_route_assist_http_dst;
        let tcp_api_bootstrap_owned_by_browser_full_country_ban =
            tcp_api_bootstrap_owned_by_browser && is_full_country_ban_known_roblox_http_dst;
        let tcp_api_bootstrap_known_unrelated = tcp_api_bootstrap_owner
            .map(|_| {
                !tcp_api_bootstrap_owned_by_tunnel
                    && !tcp_api_bootstrap_owned_by_browser_route_assist
                    && !tcp_api_bootstrap_owned_by_browser_full_country_ban
            })
            .unwrap_or(false);
        let tcp_api_bootstrap_owner_missing =
            is_tcp_api_bootstrap_syn && !snapshot_tunnel_hit && tcp_api_bootstrap_owner.is_none();
        let is_full_country_ban_effective_http_dst = is_full_country_ban_known_roblox_http_dst
            || (tcp_api_bootstrap_owner_missing && is_full_country_ban_owner_missing_http_dst);
        let tcp_api_bootstrap_destination_allowed = if tcp_api_bootstrap_owned_by_tunnel {
            country_ban_relays_web || is_route_assist_http_dst
        } else {
            is_full_country_ban_effective_http_dst || is_route_assist_http_dst
        };
        // Route Assist must not relay every Roblox-owned HTTPS flow: chat,
        // avatar, menus, and settings can open new unpinned TCP flows later and
        // break when dragged through the shared relay. Full country-ban bypass
        // keeps the broad Roblox-process fallback because the whole platform
        // path is blocked and direct traffic is unusable.
        let tcp_api_bootstrap_allowed = is_tcp_api_bootstrap_syn
            && !dst_is_direct_tcp
            && !tcp_api_bootstrap_known_unrelated
            && tcp_api_bootstrap_destination_allowed
            // A relayed SYN needs recorded ownership for every later packet.
            // Keep a new flow direct from its first packet if the bounded
            // ownership cache cannot admit it. Reused ports were cleared above.
            && inline_cache.len() < MAX_INLINE_CACHE_ENTRIES;
        let is_game_dst = if protocol == Protocol::Udp {
            crate::vpn::process_cache::is_game_server(dst_ip, dst_port, protocol, api_tunneling)
                && should_relay_udp_for_mode(
                    dst_ip,
                    dst_port,
                    protocol,
                    is_full_country_ban_routing,
                )
        } else {
            (is_full_country_ban_effective_http_dst || is_route_assist_http_dst)
                && is_tcp_initial_syn
                && !tcp_api_bootstrap_known_unrelated
                && inline_cache.len() < MAX_INLINE_CACHE_ENTRIES
        };
        // Record what this destination was decided to be, relayed or not.
        //
        // The logging further down only fires on the relay path, so a blocked
        // user's failing traffic — which by definition went direct — left no
        // trace at all. Build support metadata only for a new, budgeted record.
        let diagnostic_protocol = if protocol == Protocol::Tcp {
            "tcp"
        } else {
            "udp"
        };
        let diagnostic_relayed = is_game_dst || tcp_api_bootstrap_allowed;
        crate::vpn::bypass_diag::record_lazy(
            dst_ip,
            dst_port,
            diagnostic_protocol,
            diagnostic_relayed,
            || crate::vpn::bypass_diag::Decision {
                dst_ip,
                dst_port,
                protocol: diagnostic_protocol,
                relayed: diagnostic_relayed,
                owner: tcp_api_bootstrap_owner
                    .and_then(|pid| snapshot.pid_names.get(&pid).map(String::as_str)),
                owner_is_tunnel_app: tcp_api_bootstrap_owned_by_tunnel || snapshot_tunnel_hit,
                owner_is_browser: tcp_api_bootstrap_owned_by_browser,
                matched_bootstrap_pin: crate::roblox_proxy::hosts::is_active_bootstrap_ip(dst_ip),
                in_roblox_ranges: crate::vpn::process_cache::is_game_server(
                    dst_ip, dst_port, protocol, true,
                ),
                pinned_direct: dst_is_direct_tcp,
            },
        );

        if is_game_dst || tcp_api_bootstrap_allowed {
            // Log speculative tunneling for debugging (first 20 times only)
            thread_local! {
                static SPECULATIVE_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
                static TCP_API_SPECULATIVE_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
            }
            if protocol == Protocol::Tcp {
                TCP_API_SPECULATIVE_HITS.with(|c| c.set(c.get() + 1));
                let spec_count = TCP_API_SPECULATIVE_COUNT.with(|c| {
                    let n = c.get();
                    c.set(n + 1);
                    n
                });
                if spec_count < 20 {
                    log::info!(
                        "TCP API SPECULATIVE TUNNEL: {}:{} -> {}:{} (initial_syn={}, bootstrap_owner={:?}, owner_is_tunnel={}, owner_is_browser_route_assist={}, route_assist_http_dst={}, owner_missing={})",
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        is_tcp_initial_syn,
                        tcp_api_bootstrap_owner,
                        tcp_api_bootstrap_owned_by_tunnel,
                        tcp_api_bootstrap_owned_by_browser_route_assist,
                        is_route_assist_http_dst,
                        tcp_api_bootstrap_owner_missing
                    );
                }
            } else {
                let spec_count = SPECULATIVE_COUNT.with(|c| {
                    let n = c.get();
                    c.set(n + 1);
                    n
                });
                if spec_count < 20 {
                    log::info!(
                        "SPECULATIVE TUNNEL: {}:{} -> {}:{} (PID unknown, but destination is game server)",
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port
                    );
                }
            }

            // Cache speculative hits so later packets from this UDP endpoint
            // or exact TCP connection use the fast inline cache path. Critical for V3 mode where
            // inline_connection_lookup is disabled (stability fix v1.0.8).
            // Without this, every V3 packet re-does the speculative IP range check.
            //
            // TCP API bootstrap SYNs must seed the inline cache too; otherwise
            // the SYN is tunneled but the following ACK/request can bypass
            // before the Windows owner table publishes the source port.
            if inline_cache.len() < MAX_INLINE_CACHE_ENTRIES
                && let Some(entry) = InlineCacheEntry::new_capture(protocol, tcp_syn_sequence)
            {
                inline_cache.insert(cache_key, entry);
            }

            true // Speculatively tunnel to game server
        } else {
            SPECULATIVE_MISSES.with(|c| c.set(c.get() + 1));
            false
        }
    } else {
        // Process IS a tunnel app. Route Assist keeps launch-critical settings
        // + asset/CDN TCP flows direct, and only relays pinned join/control
        // destinations. Full Country Ban relays both TCP and UDP because the
        // whole platform path is blocked.
        if protocol == Protocol::Tcp && api_tunneling {
            !dst_is_direct_tcp && (country_ban_relays_web || is_route_assist_control_tcp_dst)
        } else if protocol == Protocol::Udp {
            should_relay_udp_for_mode(dst_ip, dst_port, protocol, is_full_country_ban_routing)
        } else {
            crate::vpn::process_cache::is_likely_game_traffic(dst_port, protocol, api_tunneling)
                && !dst_is_direct_tcp
        }
    };

    if is_tunnel_app
        && result
        && !dst_is_direct_tcp
        && inline_cache.len() < MAX_INLINE_CACHE_ENTRIES
        && let Some(entry) = InlineCacheEntry::new_capture(protocol, tcp_syn_sequence)
    {
        inline_cache.insert(cache_key, entry);
    }

    if more_fragments {
        FRAGMENT_DECISIONS.with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache.len() >= 4096 {
                cache.clear();
            }
            cache.insert(fragment_key, result);
        });
    }

    // Keep support summaries independent of packet rate. Check the clock only
    // at an occasional packet boundary, not on every cached decision.
    if total > 0 && total.is_multiple_of(200) && log::log_enabled!(log::Level::Info) {
        let last = LAST_LOG.with(|c| c.get());
        if last.is_none_or(|at| at.elapsed() >= Duration::from_secs(30)) {
            LAST_LOG.with(|c| c.set(Some(Instant::now())));
            let snapshot_h = SNAPSHOT_HITS.with(|c| c.get());
            let snapshot_m = SNAPSHOT_MISSES.with(|c| c.get());
            let inline_h = INLINE_HITS.with(|c| c.get());
            let port_fb = PORT_FALLBACK_HITS.with(|c| c.get());
            let tcp_api_spec = TCP_API_SPECULATIVE_HITS.with(|c| c.get());
            let spec_miss = SPECULATIVE_MISSES.with(|c| c.get());
            let frag_hits = FRAGMENT_CACHE_HITS.with(|c| c.get());
            let frag_bypass = FRAGMENT_BYPASS.with(|c| c.get());
            log::info!(
                "Cache stats: total={} snapshot_hits={} snapshot_miss={} inline_hits={} port_fallback={} tcp_api_speculative={} speculative_miss={} fragment_hits={} fragment_bypass={} | snapshot_apps={} connections={}",
                total,
                snapshot_h,
                snapshot_m,
                inline_h,
                port_fb,
                tcp_api_spec,
                spec_miss,
                frag_hits,
                frag_bypass,
                snapshot.tunnel_apps.len(),
                snapshot.connections.len()
            );
        }
    }

    // Log first 10 packets for debugging - DEBUG level
    if total < 10 {
        log::debug!(
            "Packet #{}: {}:{} {:?} -> result={} (tunnel_apps={:?})",
            total,
            src_ip,
            src_port,
            protocol,
            result,
            snapshot.tunnel_apps.iter().take(5).collect::<Vec<_>>()
        );
    }

    // V2 DIAGNOSTIC: Log first few UDP packets to high ports that are BYPASSED
    // This helps diagnose if V2 mode is incorrectly rejecting game traffic
    if !result && protocol == Protocol::Udp && dst_port >= 49152 {
        thread_local! {
            static V2_BYPASS_LOG_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        }
        let log_count = V2_BYPASS_LOG_COUNT.with(|c| {
            let n = c.get();
            c.set(n + 1);
            n
        });
        // Log first 20 high-port UDP packets that were bypassed. Keep this at
        // debug so relay-socket passthrough does not look like game/API leakage
        // in normal user logs.
        if log_count < 20 {
            log::debug!(
                "Route diagnostic: bypassed non-tunneled high-port UDP {}:{}/{:?} -> {}:{} | tunnel_app={}, port_ok=true, ip_in_ranges={}",
                src_ip,
                src_port,
                protocol,
                dst_ip,
                dst_port,
                is_tunnel_app,
                crate::vpn::process_cache::is_roblox_game_server(
                    dst_ip,
                    dst_port,
                    protocol,
                    api_tunneling
                )
            );
        }
    }

    result
}
