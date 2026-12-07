//! Deterministic, mockable network adapter selection for multi-NIC Windows setups.
//!
//! Covers diverse real-world topologies without touching live host NICs in tests:
//! - Single Ethernet or Wi-Fi
//! - Dual-NIC (active Ethernet + standby Wi-Fi, or unplugged Ethernet + active Wi-Fi)
//! - USB smartphone tethering (RNDIS / NCM / Apple Mobile Device Ethernet)
//! - PPPoE broadband (resolves the underlying physical NIC when the PPPoE
//!   pseudo-adapter is not directly NDISRD-capturable)
//! - Network bridges (falls back to the active physical sibling)
//! - Third-party VPNs & hypervisors (Tailscale, ZeroTier, WARP, WireGuard,
//!   Hyper-V, WSL, VMware, VirtualBox, Docker) filtered out unless pinned
//! - Explicit manual adapter pins and mid-session default-route failover

use std::collections::HashSet;

/// Classification of a host network adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    UsbTether,
    Ppp,
    Bridge,
    VirtualOrVpn,
    Loopback,
    Other,
}

/// Snapshot of a single host network adapter (OS-independent data model).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAdapter {
    pub guid: String,
    pub friendly_name: String,
    pub description: String,
    pub if_index: u32,
    pub is_up: bool,
    pub kind: AdapterKind,
    pub ipv4_metric: u32,
}

impl HostAdapter {
    pub fn normalized_guid(&self) -> String {
        self.guid
            .trim()
            .trim_matches(|c| c == '{' || c == '}')
            .to_ascii_lowercase()
    }
}

/// Minimal provider boundary separating Windows IP Helper / NDISRD queries from
/// deterministic adapter selection logic.
pub trait AdapterProvider {
    fn list_host_adapters(&self) -> Result<Vec<HostAdapter>, String>;
    fn default_route_if_index(&self) -> Option<u32>;
    /// GUIDs (lowercase, no braces) currently visible & bound to WinpkFilter (`nt_ndisrd`).
    fn ndisrd_bound_guids(&self) -> Result<HashSet<String>, String>;
}

/// Outcome of adapter selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterSelection {
    Selected {
        adapter: HostAdapter,
        reason: SelectionReason,
        score: i32,
    },
    BindingMissing {
        adapter: HostAdapter,
        reason: SelectionReason,
    },
    NoUsableAdapter {
        detail: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionReason {
    ManualPin,
    DefaultRouteOwner,
    PppoeUnderlyingPhysical,
    BridgeSiblingPhysical,
    BestPhysicalFallback,
}

/// Classify an adapter from its friendly name, hardware description, and NDIS
/// `IfType` (6 = Ethernet, 71 = Wi-Fi, 23 = PPP, 24 = Loopback, 131 = Tunnel).
pub fn classify_adapter_kind(if_type: u32, friendly_name: &str, description: &str) -> AdapterKind {
    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_LOOPBACK: u32 = 24;
    const IF_TYPE_WIFI: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;

    if if_type == IF_TYPE_LOOPBACK {
        return AdapterKind::Loopback;
    }

    let combined = format!(
        "{} {}",
        friendly_name.to_ascii_lowercase(),
        description.to_ascii_lowercase()
    );

    if if_type == IF_TYPE_PPP
        || combined.contains("pppoe")
        || combined.contains("wan miniport")
        || combined.contains("ndiswan")
        || combined.contains("dial-up")
    {
        return AdapterKind::Ppp;
    }

    if combined.contains("network bridge")
        || combined.contains("multiplexor")
        || combined.contains("mac bridge")
    {
        return AdapterKind::Bridge;
    }

    // Recognize real smartphone/USB tethering adapters BEFORE virtual checks so
    // mobile gamers on USB tethering are never mistakenly rejected as virtual.
    if combined.contains("remote ndis")
        || combined.contains("rndis")
        || combined.contains("apple mobile device ethernet")
        || combined.contains("usb ncm")
        || combined.contains("usb ethernet")
        || combined.contains("android")
    {
        return AdapterKind::UsbTether;
    }

    const VIRTUAL_MARKERS: &[&str] = &[
        "tailscale",
        "zerotier",
        "wireguard",
        "wintun",
        "cloudflare warp",
        "nordlynx",
        "mullvad",
        "protonvpn",
        "tap-windows",
        "openvpn",
        "radmin",
        "hamachi",
        "hyper-v",
        "vethernet",
        "wsl",
        "vmware",
        "virtualbox",
        "docker",
        "vboxnet",
        "teredo",
        "isatap",
        "6to4",
        "npcap loopback",
        "km-test loopback",
    ];
    if if_type == IF_TYPE_TUNNEL || VIRTUAL_MARKERS.iter().any(|m| combined.contains(m)) {
        return AdapterKind::VirtualOrVpn;
    }

    match if_type {
        IF_TYPE_WIFI => AdapterKind::Wifi,
        IF_TYPE_ETHERNET => AdapterKind::Ethernet,
        _ => {
            if combined.contains("wi-fi")
                || combined.contains("wireless")
                || combined.contains("wlan")
            {
                AdapterKind::Wifi
            } else if combined.contains("ethernet") || combined.contains("gigabit") {
                AdapterKind::Ethernet
            } else {
                AdapterKind::Other
            }
        }
    }
}

fn is_physical_uplink(kind: AdapterKind) -> bool {
    matches!(
        kind,
        AdapterKind::Ethernet | AdapterKind::Wifi | AdapterKind::UsbTether
    )
}

fn score_physical_candidate(adapter: &HostAdapter, default_if_index: Option<u32>) -> i32 {
    let mut score = 0i32;
    if default_if_index == Some(adapter.if_index) {
        score += 1000;
    }
    score += match adapter.kind {
        AdapterKind::Ethernet => 300,
        AdapterKind::Wifi => 250,
        AdapterKind::UsbTether => 220,
        AdapterKind::Other => 100,
        AdapterKind::Bridge
        | AdapterKind::Ppp
        | AdapterKind::VirtualOrVpn
        | AdapterKind::Loopback => -500,
    };
    if adapter.is_up {
        score += 200;
    } else {
        score -= 400;
    }
    // Lower Windows interface metric wins ties cleanly.
    score -= (adapter.ipv4_metric.min(500) as i32) / 2;
    score
}

/// Select the best adapter for WinpkFilter capture from a provider snapshot.
pub fn select_best_adapter(
    provider: &dyn AdapterProvider,
    manual_pin_guid: Option<&str>,
) -> AdapterSelection {
    let adapters = match provider.list_host_adapters() {
        Ok(list) => list,
        Err(err) => {
            return AdapterSelection::NoUsableAdapter {
                detail: format!("Could not enumerate host network adapters: {err}"),
            };
        }
    };

    let bound_guids = match provider.ndisrd_bound_guids() {
        Ok(set) => set,
        Err(err) => {
            return AdapterSelection::NoUsableAdapter {
                detail: format!("Could not query WinpkFilter adapter bindings: {err}"),
            };
        }
    };

    let default_if = provider.default_route_if_index();

    // 1. Explicit manual adapter pin always takes precedence.
    if let Some(pin) = manual_pin_guid {
        let target = pin
            .trim()
            .trim_matches(|c| c == '{' || c == '}')
            .to_ascii_lowercase();
        let Some(pinned) = adapters.iter().find(|a| a.normalized_guid() == target) else {
            return AdapterSelection::NoUsableAdapter {
                detail: format!("Pinned adapter '{pin}' was not found on this machine."),
            };
        };
        if !pinned.is_up {
            return AdapterSelection::NoUsableAdapter {
                detail: format!(
                    "Pinned adapter '{}' is disconnected or down.",
                    pinned.friendly_name
                ),
            };
        }
        return if bound_guids.contains(&pinned.normalized_guid()) {
            AdapterSelection::Selected {
                adapter: pinned.clone(),
                reason: SelectionReason::ManualPin,
                score: score_physical_candidate(pinned, default_if),
            }
        } else {
            AdapterSelection::BindingMissing {
                adapter: pinned.clone(),
                reason: SelectionReason::ManualPin,
            }
        };
    }

    // 2. Inspect default-route owner first.
    if let Some(def_idx) = default_if
        && let Some(owner) = adapters.iter().find(|a| a.if_index == def_idx)
    {
        if is_physical_uplink(owner.kind) && owner.is_up {
            return if bound_guids.contains(&owner.normalized_guid()) {
                AdapterSelection::Selected {
                    adapter: owner.clone(),
                    reason: SelectionReason::DefaultRouteOwner,
                    score: score_physical_candidate(owner, default_if),
                }
            } else {
                AdapterSelection::BindingMissing {
                    adapter: owner.clone(),
                    reason: SelectionReason::DefaultRouteOwner,
                }
            };
        }

        // PPPoE or Bridge default route: capture on the underlying active physical NIC.
        if matches!(owner.kind, AdapterKind::Ppp | AdapterKind::Bridge) {
            let reason = if owner.kind == AdapterKind::Ppp {
                SelectionReason::PppoeUnderlyingPhysical
            } else {
                SelectionReason::BridgeSiblingPhysical
            };
            if let Some(underlying) = best_physical_adapter(&adapters, default_if, &bound_guids) {
                return AdapterSelection::Selected {
                    score: score_physical_candidate(underlying, default_if),
                    adapter: underlying.clone(),
                    reason,
                };
            }
            if let Some(unbound) = best_physical_adapter_ignoring_binding(&adapters, default_if) {
                return AdapterSelection::BindingMissing {
                    adapter: unbound.clone(),
                    reason,
                };
            }
        }
    }

    // 3. Fallback: pick highest-scoring active physical uplink (ignoring virtual/VPN/loopback).
    if let Some(best) = best_physical_adapter(&adapters, default_if, &bound_guids) {
        return AdapterSelection::Selected {
            score: score_physical_candidate(best, default_if),
            adapter: best.clone(),
            reason: SelectionReason::BestPhysicalFallback,
        };
    }

    if let Some(unbound) = best_physical_adapter_ignoring_binding(&adapters, default_if) {
        return AdapterSelection::BindingMissing {
            adapter: unbound.clone(),
            reason: SelectionReason::BestPhysicalFallback,
        };
    }

    AdapterSelection::NoUsableAdapter {
        detail: "No active physical Ethernet, Wi-Fi, or USB-tethered adapter was found.".into(),
    }
}

/// Detect whether the active default route moved to a different usable physical
/// adapter mid-session (e.g., Ethernet unplugged and Wi-Fi took over).
pub fn detect_route_failover(
    provider: &dyn AdapterProvider,
    current_guid: &str,
    manual_pin_guid: Option<&str>,
) -> Option<HostAdapter> {
    if manual_pin_guid.is_some() {
        return None;
    }
    let current_norm = current_guid
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase();
    match select_best_adapter(provider, None) {
        AdapterSelection::Selected { adapter, .. } if adapter.normalized_guid() != current_norm => {
            Some(adapter)
        }
        _ => None,
    }
}

fn best_physical_adapter<'a>(
    adapters: &'a [HostAdapter],
    default_if: Option<u32>,
    bound_guids: &HashSet<String>,
) -> Option<&'a HostAdapter> {
    adapters
        .iter()
        .filter(|a| a.is_up && is_physical_uplink(a.kind))
        .filter(|a| bound_guids.contains(&a.normalized_guid()))
        .max_by_key(|a| score_physical_candidate(a, default_if))
}

fn best_physical_adapter_ignoring_binding<'a>(
    adapters: &'a [HostAdapter],
    default_if: Option<u32>,
) -> Option<&'a HostAdapter> {
    adapters
        .iter()
        .filter(|a| a.is_up && is_physical_uplink(a.kind))
        .max_by_key(|a| score_physical_candidate(a, default_if))
}

/// In-memory mock provider for deterministic multi-device topology tests.
#[derive(Debug, Clone, Default)]
pub struct MockAdapterProvider {
    pub adapters: Vec<HostAdapter>,
    pub default_if_index: Option<u32>,
    pub bound_guids: HashSet<String>,
}

impl AdapterProvider for MockAdapterProvider {
    fn list_host_adapters(&self) -> Result<Vec<HostAdapter>, String> {
        Ok(self.adapters.clone())
    }

    fn default_route_if_index(&self) -> Option<u32> {
        self.default_if_index
    }

    fn ndisrd_bound_guids(&self) -> Result<HashSet<String>, String> {
        Ok(self.bound_guids.clone())
    }
}
