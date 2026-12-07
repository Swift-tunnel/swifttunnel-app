//! RFC 1071/793/768 IPv4/TCP/UDP checksum recomputation and TCP SYN MSS clamping.

/// Accumulate big-endian 16-bit one's-complement words over `data` using
/// unrolled 8-byte chunks into a 64-bit accumulator (zero inner-loop branches).
#[inline(always)]
fn sum_ones_complement_be(data: &[u8], mut sum: u64) -> u64 {
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let w0 = u16::from_be_bytes([c[0], c[1]]) as u64;
        let w1 = u16::from_be_bytes([c[2], c[3]]) as u64;
        let w2 = u16::from_be_bytes([c[4], c[5]]) as u64;
        let w3 = u16::from_be_bytes([c[6], c[7]]) as u64;
        sum += w0 + w1 + w2 + w3;
    }
    let rem = chunks.remainder();
    let mut pairs = rem.chunks_exact(2);
    for p in &mut pairs {
        sum += u16::from_be_bytes([p[0], p[1]]) as u64;
    }
    if let Some(&last) = pairs.remainder().first() {
        sum += (last as u64) << 8;
    }
    sum
}

#[inline(always)]
fn fold_checksum(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Calculate IP header checksum (RFC 1071)
pub(super) fn calculate_ip_checksum(header: &[u8]) -> u16 {
    fold_checksum(sum_ones_complement_be(header, 0))
}

/// Calculate TCP checksum with pseudo-header (RFC 793)
/// packet: Full IP packet (starting at IP header)
/// ihl: IP header length in bytes
pub(super) fn calculate_tcp_checksum(packet: &[u8], ihl: usize) -> u16 {
    if packet.len() < ihl + 20 {
        return 0;
    }

    let total_len = match ipv4_total_len(packet, ihl) {
        Some(total_len) => total_len,
        None => return 0,
    };
    let tcp_len = total_len - ihl;
    if tcp_len < 20 {
        return 0;
    }

    let src_ip = &packet[12..16];
    let dst_ip = &packet[16..20];
    let tcp_segment = &packet[ihl..total_len];

    // Pseudo-header: src IP (4) + dst IP (4) + zero + protocol (6) + TCP length
    let mut sum: u64 = u16::from_be_bytes([src_ip[0], src_ip[1]]) as u64
        + u16::from_be_bytes([src_ip[2], src_ip[3]]) as u64
        + u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u64
        + u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u64
        + 6u64
        + tcp_len as u64;

    // Split around bytes 16..18 (checksum field) so the inner loop has zero branches.
    // Both 16 and 18 are even, so 16-bit alignment is preserved on both halves.
    sum = sum_ones_complement_be(&tcp_segment[..16], sum);
    sum = sum_ones_complement_be(&tcp_segment[18..], sum);

    fold_checksum(sum)
}

/// Calculate UDP checksum with pseudo-header (RFC 768)
/// packet: Full IP packet (starting at IP header)
/// ihl: IP header length in bytes
pub(super) fn calculate_udp_checksum(packet: &[u8], ihl: usize) -> u16 {
    if packet.len() < ihl + 8 {
        return 0;
    }

    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if udp_len < 8 || packet.len() < ihl + udp_len {
        return 0;
    }

    let src_ip = &packet[12..16];
    let dst_ip = &packet[16..20];
    let udp_datagram = &packet[ihl..ihl + udp_len];

    // Pseudo-header: src IP (4) + dst IP (4) + zero + protocol (17) + UDP length
    let mut sum: u64 = u16::from_be_bytes([src_ip[0], src_ip[1]]) as u64
        + u16::from_be_bytes([src_ip[2], src_ip[3]]) as u64
        + u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u64
        + u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u64
        + 17u64
        + udp_len as u64;

    // Split around bytes 6..8 (checksum field) so the inner loop has zero branches.
    // Both 6 and 8 are even, so 16-bit alignment is preserved on both halves.
    sum = sum_ones_complement_be(&udp_datagram[..6], sum);
    sum = sum_ones_complement_be(&udp_datagram[8..], sum);

    let checksum = fold_checksum(sum);
    // UDP checksum of 0 means "no checksum" - use 0xFFFF instead
    if checksum == 0 { 0xFFFF } else { checksum }
}

#[inline(always)]
pub(super) fn ipv4_total_len(packet: &[u8], ihl: usize) -> Option<usize> {
    if packet.len() < 4 || ihl < 20 {
        return None;
    }

    let total_len = ipv4_declared_total_len(packet)?;
    if total_len < ihl || packet.len() < total_len {
        return None;
    }

    Some(total_len)
}

#[inline(always)]
pub(super) fn ipv4_declared_total_len(packet: &[u8]) -> Option<usize> {
    if packet.len() < 4 {
        return None;
    }

    Some(u16::from_be_bytes([packet[2], packet[3]]) as usize)
}

#[inline(always)]
pub(super) fn ipv4_is_fragment(packet: &[u8]) -> bool {
    if packet.len() < 8 {
        return false;
    }
    let fragment_bits = u16::from_be_bytes([packet[6], packet[7]]);
    (fragment_bits & 0x2000) != 0 || (fragment_bits & 0x1FFF) != 0
}

/// Clamp outbound TCP SYN MSS so tunneled TCP does not create inner packets
/// larger than the relay TUN path can forward without fragmentation.
pub(super) fn clamp_tcp_mss_for_relay(packet: &mut [u8], max_inner_packet_len: usize) -> bool {
    const TCP_FLAG_SYN: u8 = 0x02;
    const TCP_OPTION_EOL: u8 = 0;
    const TCP_OPTION_NOP: u8 = 1;
    const TCP_OPTION_MSS: u8 = 2;
    const TCP_OPTION_MSS_LEN: usize = 4;
    const MAX_IPV4_TCP_HEADER_WITH_OPTIONS: usize = 60;
    // Relay TCP/API forwarding is carried inside the client<->relay UDP path,
    // not only through swifttun0 (MTU 1400). Some ISP/mobile/censored paths have
    // a lower real MTU than our optimistic probe reports; keeping the outer
    // datagram under ~1280 avoids silent oversize drops on relayed gamejoin/API
    // responses.
    const RELAY_TUN_SAFE_TCP_MSS: usize = 1200;

    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return false;
    }

    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    let total_len = match ipv4_total_len(packet, ihl) {
        Some(total_len) => total_len,
        None => return false,
    };
    let packet = &mut packet[..total_len];

    if ipv4_is_fragment(packet) || packet[9] != 6 || packet.len() < ihl + 20 {
        return false;
    }

    let tcp_offset = ihl;
    let tcp_header_len = ((packet[tcp_offset + 12] >> 4) as usize) * 4;
    if tcp_header_len < 20 || packet.len() < tcp_offset + tcp_header_len {
        return false;
    }

    if (packet[tcp_offset + 13] & TCP_FLAG_SYN) == 0 {
        return false;
    }

    let max_mss = max_inner_packet_len
        .saturating_sub(MAX_IPV4_TCP_HEADER_WITH_OPTIONS)
        .min(RELAY_TUN_SAFE_TCP_MSS);
    if max_mss == 0 || max_mss > u16::MAX as usize {
        return false;
    }
    let max_mss = max_mss as u16;

    let options_end = tcp_offset + tcp_header_len;
    let mut i = tcp_offset + 20;
    while i < options_end {
        match packet[i] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => i += 1,
            kind => {
                if i + 1 >= options_end {
                    break;
                }
                let option_len = packet[i + 1] as usize;
                if option_len < 2 || i + option_len > options_end {
                    break;
                }

                if kind == TCP_OPTION_MSS && option_len == TCP_OPTION_MSS_LEN {
                    let current_mss = u16::from_be_bytes([packet[i + 2], packet[i + 3]]);
                    if current_mss > max_mss {
                        packet[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                        return true;
                    }
                    return false;
                }

                i += option_len;
            }
        }
    }

    false
}

/// Fix checksums in an IP packet (modifies packet in place)
/// Returns true if checksums were fixed
pub(super) fn fix_packet_checksums(packet: &mut [u8]) -> bool {
    if packet.len() < 20 {
        return false;
    }

    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if packet.len() < ihl {
        return false;
    }

    let total_len = match ipv4_total_len(packet, ihl) {
        Some(total_len) => total_len,
        None => return false,
    };
    let packet = &mut packet[..total_len];

    // Fix IP header checksum
    packet[10] = 0;
    packet[11] = 0;
    let ip_checksum = calculate_ip_checksum(&packet[..ihl]);
    packet[10] = (ip_checksum >> 8) as u8;
    packet[11] = (ip_checksum & 0xFF) as u8;

    // For fragmented IP packets, transport headers are incomplete:
    // only the first fragment contains TCP/UDP ports and many fragments contain
    // no transport header at all. Rewriting transport checksums here would corrupt
    // fragmented datagrams, so only fix the IP header checksum.
    if ipv4_is_fragment(packet) {
        return true;
    }

    let protocol = packet[9];
    let transport_offset = ihl;

    // Fix TCP checksum
    if protocol == 6 && packet.len() >= transport_offset + 20 {
        packet[transport_offset + 16] = 0;
        packet[transport_offset + 17] = 0;
        let tcp_checksum = calculate_tcp_checksum(packet, ihl);
        packet[transport_offset + 16] = (tcp_checksum >> 8) as u8;
        packet[transport_offset + 17] = (tcp_checksum & 0xFF) as u8;
        return true;
    }

    // Fix UDP checksum
    if protocol == 17 && packet.len() >= transport_offset + 8 {
        packet[transport_offset + 6] = 0;
        packet[transport_offset + 7] = 0;
        let udp_checksum = calculate_udp_checksum(packet, ihl);
        packet[transport_offset + 6] = (udp_checksum >> 8) as u8;
        packet[transport_offset + 7] = (udp_checksum & 0xFF) as u8;
        return true;
    }

    true
}
