//! Parallel Packet Interceptor - Per-CPU packet processing for <0.5ms latency
//!
//! Architecture modeled after WireGuard kernel module:
//! - Per-CPU packet workers with affinity
//! - Lock-free process cache (RCU pattern)
//! - Batch packet reading to amortize syscall overhead
//! - Separate reader/dispatcher thread feeds workers via MPSC channels
//! - Zero-allocation hot path using pre-allocated buffers
//!
//! Target: <0.5ms added latency for split tunnel routing decisions
//!
//! Optimizations:
//! - Thread-local packet buffers (eliminates per-packet heap allocs)
//! - ArrayVec for stack-allocated packet work items
//! - Adaptive channel timeout (5ms active, 150ms idle)
//!
//! ```text
//!                    ┌─────────────────────────────────────┐
//!                    │          ndisapi driver             │
//!                    └───────────────┬─────────────────────┘
//!                                    │
//!                                    ▼
//!                    ┌─────────────────────────────────────┐
//!                    │      Packet Reader Thread           │
//!                    │  (reads batches, dispatches by hash)│
//!                    └───────────────┬─────────────────────┘
//!                                    │
//!          ┌─────────────────────────┼─────────────────────────┐
//!          ▼                         ▼                         ▼
//!    ┌───────────┐             ┌───────────┐             ┌───────────┐
//!    │ Worker 0  │             │ Worker 1  │             │ Worker N  │
//!    │ (core 0)  │             │ (core 1)  │             │ (core N)  │
//!    └─────┬─────┘             └─────┬─────┘             └─────┬─────┘
//!          │                         │                         │
//!          └─────────────────────────┼─────────────────────────┘
//!                                    │
//!               ┌────────────────────┴────────────────────┐
//!               ▼                                         ▼
//!       ┌──────────────┐                         ┌──────────────┐
//!       │  V3 UDP Relay│                         │  Passthrough │
//!       │  (Server)    │                         │  (Adapter)   │
//!       └──────────────┘                         └──────────────┘
//! ```

use super::owner_table::{bounded_ip_helper_entries, read_owner_rows};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(test)]
use arrayvec::ArrayVec;
use serde::Serialize;

use crate::process_names::process_name_matches_any_tunnel_app;

use super::game_destination::known_or_observed as is_roblox_game_server_ip;
use super::ipv6_recovery::{
    delete_ipv6_marker, finish_recorded_ipv6_restore, has_ipv6_binding_native,
    install_recorded_ipv6_block, remove_winpkfilter_ipv6_block_filters, restore_ipv6_from_marker,
    write_ipv6_marker_winpkfilter,
};
#[cfg(test)]
use super::process_cache::DNS_PORT;
use super::process_cache::{LockFreeProcessCache, ProcessSnapshot};
use super::process_tracker::{ConnectionKey, Protocol};
use super::{VpnError, VpnResult};

// ============================================================================
// ZERO-ALLOCATION BUFFER MANAGEMENT
// ============================================================================

/// Maximum Ethernet frame size (MTU 1500 + headers)
const MAX_PACKET_SIZE: usize = 1600;
/// Soft cap on unique detected game server IPs per session. Sessions that
/// teleport across many Roblox instances would otherwise grow this set
/// unbounded; at this cap we stop recording new IPs for the remainder of the
/// session (existing IPs still re-register harmlessly).
const MAX_DETECTED_GAME_SERVERS: usize = 10_000;

/// Packet reader rebind budget. Transient NDIS glitches (sleep/resume, WLAN
/// roam, driver reset, ndisrd.sys handle staleness) can make `read_packets`
/// return `0x80070057 ERROR_INVALID_PARAMETER`. Instead of tearing down the
/// tunnel on the first failure (which showed a fake "Connected" UI on ferdi's
/// Realtek RTL8821CE), we rebind fresh handles up to this many times before
/// escalating to `workers_panicked`. Any successful read resets the counter.
const READER_MAX_REBINDS: u32 = 3;
const READER_REACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);

/// Backoff between rebind attempts. Short at first (transient blip) then
/// grows to give NDIS a moment to resettle after a driver reset.
const REBIND_BACKOFFS: [Duration; READER_MAX_REBINDS as usize] = [
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_secs(2),
];

/// Why the split-tunnel interceptor's internal threads stopped, surfaced to
/// the connection monitor so it can pick an actionable error message instead
/// of collapsing distinct failures into one string.
///
/// Stored in an `AtomicU8` (`workers_panic_cause`); a value of `0` means the
/// threads are still running. The variants distinguish failures so the user
/// can actually do about it:
///
/// - `ReaderHandleLost` — the packet reader could not acquire or hold its NDIS
///   adapter handle (rebind budget exhausted, initial acquire failed, a
///   route-change restart failed, or the reader thread had to be abandoned on
///   a join timeout). This is the driver-handle-loss class; the UI should
///   offer the reinstall-driver CTA.
/// - `InternalThreadFailed`: a reader, packet worker or inbound receiver
///   failed unexpectedly. This alone does not prove the driver is missing;
///   the UI should offer a reconnect rather than an automatic reinstall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerPanicCause {
    ReaderHandleLost,
    InternalThreadFailed,
    PacketForwardingFailed,
}

impl WorkerPanicCause {
    pub fn as_u8(self) -> u8 {
        match self {
            WorkerPanicCause::ReaderHandleLost => 1,
            WorkerPanicCause::InternalThreadFailed => 2,
            WorkerPanicCause::PacketForwardingFailed => 3,
        }
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(WorkerPanicCause::ReaderHandleLost),
            2 => Some(WorkerPanicCause::InternalThreadFailed),
            3 => Some(WorkerPanicCause::PacketForwardingFailed),
            _ => None,
        }
    }
}

/// Records the first worker-panic cause to occur this session. First write
/// wins: a later generic teardown (e.g. the reader join timeout in `stop()`)
/// must not clobber the specific cause the failing thread already reported.
fn record_worker_panic_cause(flag: &AtomicU8, cause: WorkerPanicCause) {
    let _ = flag.compare_exchange(0, cause.as_u8(), Ordering::AcqRel, Ordering::Acquire);
}

fn supervise_network_worker(
    name: &str,
    stop_flag: &AtomicBool,
    failure_flag: &AtomicU8,
    run: impl FnOnce() -> Result<(), String>,
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    match outcome {
        Ok(Ok(())) if stop_flag.load(Ordering::Acquire) => return,
        Ok(Ok(())) => log::error!("{name} exited without a stop request"),
        Ok(Err(error)) => log::error!("{name} failed: {error}"),
        Err(_) => log::error!("{name} panicked; networking recovery is required"),
    }
    // A live reader can otherwise keep feeding a dead worker's queue while
    // the UI still reports Connected. Use the same recovery as reader/inbound
    // failures, and preserve any more-specific cause already recorded.
    record_worker_panic_cause(failure_flag, WorkerPanicCause::InternalThreadFailed);
}

/// Direct traffic shares the capture queue with game traffic. Repeated failed
/// passthrough IOCTLs must not silently blackhole the rest of the PC while the
/// relay itself still answers. Track directions independently; a success or
/// orderly stop must not turn a transient failure into a fatal session error.
#[derive(Default)]
struct PassthroughSendHealth {
    consecutive_errors: u32,
    total_errors: u64,
    first_error_at: Option<std::time::Instant>,
}

const PASSTHROUGH_SEND_FAILURE_LIMIT: u32 = 3;
const PASSTHROUGH_SEND_FAILURE_GRACE: Duration = Duration::from_secs(1);

impl PassthroughSendHealth {
    fn forward<E: std::fmt::Display>(
        &mut self,
        direction: &'static str,
        packets: u32,
        stopping: bool,
        send: impl FnOnce() -> Result<(), E>,
    ) -> VpnResult<()> {
        self.forward_with_clock(direction, packets, stopping, send, std::time::Instant::now)
    }

    fn forward_with_clock<E: std::fmt::Display>(
        &mut self,
        direction: &'static str,
        packets: u32,
        stopping: bool,
        send: impl FnOnce() -> Result<(), E>,
        now: impl FnOnce() -> std::time::Instant,
    ) -> VpnResult<()> {
        if packets == 0 {
            return Ok(());
        }
        match send() {
            Ok(()) => {
                self.consecutive_errors = 0;
                self.first_error_at = None;
            }
            // Still drain an already captured batch during orderly shutdown,
            // without turning a racing driver close into a new session error.
            Err(_) if stopping => {}
            Err(error) => {
                // No clock read on successful forwarding. Three failed batches
                // can occur within one driver hiccup; require sustained failure.
                let now = now();
                let since = *self.first_error_at.get_or_insert(now);
                self.consecutive_errors = self.consecutive_errors.saturating_add(1);
                if sample_forward_failure(&mut self.total_errors) {
                    log::warn!(
                        "Packet passthrough failed: direction={direction} packets={packets} streak={} total_errors={} error={error}",
                        self.consecutive_errors,
                        self.total_errors
                    );
                }
                if self.consecutive_errors >= PASSTHROUGH_SEND_FAILURE_LIMIT
                    && now.saturating_duration_since(since) >= PASSTHROUGH_SEND_FAILURE_GRACE
                {
                    return Err(VpnError::PacketForwardingFailed(format!(
                        "{direction}: {} consecutive failed sends over {} ms; {error}",
                        self.consecutive_errors,
                        now.saturating_duration_since(since).as_millis()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// TCP owner-table refresh cadence while API tunneling is active and a tunnel
/// process is present. Teleport/API HTTPS flows can be brief, so the normal
/// 2s fallback misses too many source ports.
const API_TUNNEL_TCP_FAST_REFRESH_MS: u64 = 100;

/// Keep recently observed Roblox-owned TCP source ports briefly so one missed
/// owner-table sample does not immediately declassify an active API flow.
const API_TUNNEL_TCP_PORT_RETENTION_SECS: u64 = 10;

/// Decision returned by the rebind state machine for each read outcome.
///
/// Extracted from the reader loop so the branching (increment / reset /
/// budget check / stop-flag shortcut) can be exercised by unit tests without
/// spinning up ndisapi or an adapter. The reader is a Windows-only path that
/// can't run in CI, so these tests are the only place the logic is verified
/// automatically.
#[derive(Debug, PartialEq, Eq)]
enum RebindDecision {
    /// Stop was already requested; exit the loop cleanly without counting the
    /// error against the budget.
    Stop,
    /// Budget exhausted; the reader should surface a fatal error.
    Fatal,
    /// Transient error; sleep for this long, drop the bindings, and retry.
    Backoff(Duration),
}

/// A drained queue can report an error, but a definitely lost device/handle
/// must still enter recovery. Preserve legacy handling of unspecified empty
/// queue errors; do not assume all driver versions use the same empty code.
fn reader_can_ignore_drain_error(draining: bool, error: &windows::core::Error) -> bool {
    draining && !reader_lost_device(error)
}

fn reader_lost_device(error: &windows::core::Error) -> bool {
    use windows::Win32::Foundation::{
        ERROR_DEV_NOT_EXIST, ERROR_DEVICE_NOT_CONNECTED, ERROR_INVALID_HANDLE, ERROR_NO_SUCH_DEVICE,
    };
    [
        ERROR_INVALID_HANDLE,
        ERROR_DEV_NOT_EXIST,
        ERROR_DEVICE_NOT_CONNECTED,
        ERROR_NO_SUCH_DEVICE,
    ]
    .into_iter()
    .any(|code| error.code() == windows::core::HRESULT::from_win32(code.0))
}

/// Event wakes in a row that may find the driver queue empty before the read
/// error is treated as a failed handle.
const READER_EMPTY_WAKE_LIMIT: u32 = 2;

/// The packet event is reset before each read. A packet that arrives after
/// the reset and is taken by that same read leaves the event signaled over an
/// empty queue, and WinpkFilter answers the next read with
/// ERROR_INVALID_PARAMETER. That is an empty queue, not a dead handle.
///
/// 3.9.8 sent every one of those through the rebind path: on real PCs the
/// reader dropped and reopened its driver handles up to 135 times a minute,
/// stalling all traffic on the adapter each time. Each stale signal follows a
/// read that returned packets, so more than a couple in a row with no packet
/// between them is a real failure and still spends the rebind budget.
fn reader_can_ignore_empty_wake(empty_wakes: u32, error: &windows::core::Error) -> bool {
    empty_wakes < READER_EMPTY_WAKE_LIMIT && !reader_lost_device(error)
}

/// Pure state machine for reader rebind budget accounting.
///
/// Kept deliberately tiny: only the fields that affect the decision. The
/// reader owns this alongside its other state (bindings Option, event handles,
/// etc.) — nothing here touches ndisapi or threading.
struct RebindState {
    attempts: u32,
    max_attempts: u32,
    backoffs: &'static [Duration],
    reacquire_started: Option<Instant>,
}

impl RebindState {
    fn new(max_attempts: u32, backoffs: &'static [Duration]) -> Self {
        debug_assert_eq!(
            backoffs.len(),
            max_attempts as usize,
            "backoffs length must equal max_attempts"
        );
        Self {
            attempts: 0,
            max_attempts,
            backoffs,
            reacquire_started: None,
        }
    }

    fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Call on a successful read. Returns the prior attempt count (caller
    /// logs recovery when this is nonzero). Idempotent when already zero.
    fn record_success(&mut self) -> u32 {
        let prior = self.attempts;
        self.attempts = 0;
        self.reacquire_started = None;
        prior
    }

    /// Missing adapter handles have a separate settling window. Counting only
    /// read errors cannot bound this path because no further reads can occur.
    fn record_acquire_error(&mut self, now: Instant, stop_requested: bool) -> RebindDecision {
        if stop_requested {
            return RebindDecision::Stop;
        }
        let started = *self.reacquire_started.get_or_insert(now);
        let remaining =
            READER_REACQUIRE_TIMEOUT.saturating_sub(now.saturating_duration_since(started));
        if remaining.is_zero() {
            RebindDecision::Fatal
        } else {
            RebindDecision::Backoff(remaining.min(Duration::from_millis(200)))
        }
    }

    /// Call on a read error. `stop_requested` is the current value of the
    /// stop flag; when true the reader exits cleanly without consuming budget.
    fn record_error(&mut self, stop_requested: bool) -> RebindDecision {
        if stop_requested {
            return RebindDecision::Stop;
        }
        self.attempts = self.attempts.saturating_add(1);
        if self.attempts > self.max_attempts {
            return RebindDecision::Fatal;
        }
        // `attempts` is in `1..=max_attempts` here, so `attempts - 1` is a
        // valid index into `backoffs` (length == max_attempts).
        let idx = (self.attempts - 1) as usize;
        RebindDecision::Backoff(self.backoffs[idx])
    }
}

/// Minimum gap between PowerShell default-route lookups; see
/// `get_default_route_info_powershell`.
const POWERSHELL_ROUTE_FALLBACK_INTERVAL: Duration = Duration::from_secs(30);

fn powershell_route_fallback_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| {
        now.saturating_duration_since(last) >= POWERSHELL_ROUTE_FALLBACK_INTERVAL
    })
}

/// How often a connected session re-probes the default route.
///
/// The connection monitor asks every 500ms. Each probe enumerates every
/// adapter with `GetAdaptersAddresses` several times (interface state twice,
/// the point-to-point check, the network signature), which is a heavy query
/// into the network stack, and it ran for the whole session just to notice a
/// rare Ethernet/Wi-Fi switch. Two seconds still catches that switch quickly.
const ROUTE_CHANGE_CHECK_INTERVAL: Duration = Duration::from_secs(2);

fn route_change_check_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= ROUTE_CHANGE_CHECK_INTERVAL)
}

/// Sleep for `total`, waking at most every 50ms to check `stop_flag`. Returns
/// `true` if the caller should exit because `stop_flag` is set. Used during
/// the reader rebind backoff so disconnect stays responsive.
fn interruptible_sleep(total: Duration, stop_flag: &AtomicBool) -> bool {
    let start = Instant::now();
    while start.elapsed() < total {
        if stop_flag.load(Ordering::Acquire) {
            return true;
        }
        let remaining = total.saturating_sub(start.elapsed());
        std::thread::sleep(std::cmp::min(Duration::from_millis(50), remaining));
    }
    stop_flag.load(Ordering::Acquire)
}

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::NetworkManagement::IpHelper::{GetAdaptersInfo, IP_ADAPTER_INFO};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

#[derive(Debug, Clone, Copy)]
struct DefaultRouteInfo {
    if_index: u32,
    metric: u32,
    next_hop: u32,
}

#[derive(Debug, Clone, Copy)]
enum DefaultRouteSource {
    GameRoute,
    InternetFallback,
    NativeTableFallback,
    PowerShellFallback,
    Unresolved,
}

impl DefaultRouteSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::GameRoute => "game_route",
            Self::InternetFallback => "internet_fallback",
            Self::NativeTableFallback => "native_table_fallback",
            Self::PowerShellFallback => "powershell_fallback",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Debug, Clone)]
struct PhysicalCandidate {
    idx: usize,
    guid: String,
    friendly_name: String,
    description: String,
    kind: String,
    internal_name: String,
    if_index: Option<u32>,
    score: i32,
    is_up: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingStage {
    ExactRouteMatch,
    ManualPreference,
    RememberedOverride,
    WinpkFilterBindingDisabled,
    WinpkFilterBindingMissing,
    WanFallback,
    BridgeSibling,
    RouteOwnerFallback,
    SingleCandidateFallback,
    SmartAuto,
    Unrecoverable,
}

impl BindingStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::ExactRouteMatch => "exact_route_match",
            Self::ManualPreference => "manual_preference",
            Self::RememberedOverride => "remembered_override",
            Self::WinpkFilterBindingDisabled => "winpkfilter_binding_disabled",
            Self::WinpkFilterBindingMissing => "winpkfilter_binding_missing",
            Self::WanFallback => "wan_fallback",
            Self::BridgeSibling => "bridge_sibling",
            Self::RouteOwnerFallback => "route_owner_fallback",
            Self::SingleCandidateFallback => "single_candidate_fallback",
            Self::SmartAuto => "smart_auto",
            Self::Unrecoverable => "unrecoverable",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkAdapterInfo {
    pub guid: String,
    pub friendly_name: String,
    pub description: String,
    pub if_index: u32,
    pub is_up: bool,
    pub is_default_route: bool,
    pub kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingPreferenceSource {
    Manual,
    RememberedAuto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterBindingPreference {
    pub guid: String,
    pub source: BindingPreferenceSource,
    pub network_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BindingCandidateInfo {
    pub guid: String,
    pub friendly_name: String,
    pub description: String,
    pub if_index: Option<u32>,
    pub is_up: bool,
    pub is_default_route: bool,
    pub kind: String,
    pub stage: String,
    pub reason: String,
    pub score: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct BindingPreflightInfo {
    pub status: String,
    pub reason: String,
    pub network_signature: String,
    pub route_resolution_source: String,
    pub route_resolution_target_ip: Option<String>,
    pub resolved_if_index: Option<u32>,
    pub recommended_guid: Option<String>,
    pub cached_override_used: bool,
    pub binding_stage: Option<String>,
    pub candidates: Vec<BindingCandidateInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SplitTunnelDiagnostics {
    pub adapter_name: Option<String>,
    pub adapter_guid: Option<String>,
    pub selected_if_index: Option<u32>,
    pub resolved_if_index: Option<u32>,
    pub has_default_route: bool,
    pub packets_tunneled: u64,
    pub packets_bypassed: u64,
    pub route_resolution_source: String,
    pub route_resolution_target_ip: Option<String>,
    pub manual_binding_active: bool,
    pub binding_reason: String,
    pub binding_stage: String,
    pub cached_override_used: bool,
    pub network_signature: Option<String>,
    pub last_validation_result: String,
    /// Process-lifetime count of worker threads we had to detach via
    /// `mem::forget` because they did not stop within the join timeout.
    /// Non-zero means a previous interceptor session leaked threads — fail
    /// the harness build, investigate before shipping.
    pub leaked_worker_threads: u64,
}

/// Native IP Helper headers contain pointers and unions with native alignment.
/// Keep the trailing API output in the same aligned, zeroed allocation.
fn ip_helper_storage<T>(bytes: u32) -> Vec<u64> {
    const {
        assert!(std::mem::align_of::<T>() <= std::mem::align_of::<u64>());
    }
    vec![
        0;
        (bytes as usize)
            .max(std::mem::size_of::<T>())
            .div_ceil(std::mem::size_of::<u64>())
    ]
}

fn route_table_rows(
    storage: &[u64],
    returned_bytes: usize,
) -> Option<&[windows::Win32::NetworkManagement::IpHelper::MIB_IPFORWARDROW]> {
    use std::mem::{offset_of, size_of, size_of_val};
    use windows::Win32::NetworkManagement::IpHelper::{MIB_IPFORWARDROW, MIB_IPFORWARDTABLE};

    const {
        assert!(std::mem::align_of::<MIB_IPFORWARDROW>() <= std::mem::align_of::<u64>());
        assert!(
            offset_of!(MIB_IPFORWARDTABLE, table) % std::mem::align_of::<MIB_IPFORWARDROW>() == 0
        );
    }
    let bytes = returned_bytes;
    let offset = offset_of!(MIB_IPFORWARDTABLE, table);
    if bytes > size_of_val(storage) || bytes < offset || bytes < size_of::<u32>() {
        return None;
    }
    // The header and rows contain integer fields only. The backing u64 slice
    // supplies alignment and initialized bytes; validate the count before
    // making a slice that may extend beyond the header's single inline row.
    let count = unsafe { storage.as_ptr().cast::<u32>().read() } as usize;
    if count > (bytes - offset) / size_of::<MIB_IPFORWARDROW>() {
        return None;
    }
    Some(unsafe {
        std::slice::from_raw_parts(
            storage
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<MIB_IPFORWARDROW>(),
            count,
        )
    })
}

fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
    if ptr.0.is_null() {
        return String::new();
    }

    unsafe {
        let len = (0..).take_while(|&i| *ptr.0.add(i) != 0).count();
        let slice = std::slice::from_raw_parts(ptr.0, len);
        String::from_utf16_lossy(slice)
    }
}

/// Query `GetAdaptersAddresses` into an aligned `Vec<u64>` buffer with bounded
/// retries on `ERROR_BUFFER_OVERFLOW` (when adapters change between probe and read).
/// Returns `Ok(None)` when Windows reports 0 bytes needed, `Ok(Some(buf))` on
/// success, or `Err(win32_error_code)` on failure.
fn query_adapters_addresses(
    family: u32,
    flags: windows::Win32::NetworkManagement::IpHelper::GET_ADAPTERS_ADDRESSES_FLAGS,
) -> Result<Option<Vec<u64>>, u32> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };

    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let mut buffer = ip_helper_storage::<IP_ADAPTER_ADDRESSES_LH>(size);
        let ptr = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let rc = unsafe { GetAdaptersAddresses(family, flags, None, Some(ptr), &mut size) };
        if rc == 0 {
            return Ok(Some(buffer));
        }
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            if size == 0 {
                return Ok(None);
            }
            continue;
        }
        return Err(rc);
    }
    Err(ERROR_BUFFER_OVERFLOW.0)
}

pub fn list_network_adapters() -> VpnResult<Vec<NetworkAdapterInfo>> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let default_route_if_index = ParallelInterceptor::get_default_route_info().map(|d| d.if_index);

    let Some(buffer) = query_adapters_addresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_PREFIX)
        .map_err(|rc| {
            VpnError::SplitTunnel(format!(
                "Failed to list network adapters (GetAdaptersAddresses rc={})",
                rc
            ))
        })?
    else {
        return Ok(Vec::new());
    };

    unsafe {
        let adapter_addresses = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut out: Vec<NetworkAdapterInfo> = Vec::new();

        let mut current = adapter_addresses;
        while !current.is_null() {
            let adapter = &*current;
            let adapter_name = adapter.AdapterName.to_string().unwrap_or_default();
            let Some(guid) = ParallelInterceptor::extract_guid_ascii_lowercase(&adapter_name)
            else {
                current = adapter.Next;
                continue;
            };

            let if_index = adapter.Anonymous1.Anonymous.IfIndex;
            let is_up = adapter.OperStatus == IfOperStatusUp;

            let friendly_name = pwstr_to_string(adapter.FriendlyName);
            let description = pwstr_to_string(adapter.Description);

            // Shares `adapter_kind_from_if_type` with the binding path rather than
            // repeating the IfType map, so the picker and the selection validator
            // cannot drift apart on what counts as a tunnel.
            let if_type_kind = ParallelInterceptor::adapter_kind_from_if_type(adapter.IfType);
            let kind = if if_type_kind != "loopback"
                && (ParallelInterceptor::third_party_vpn_product(&friendly_name).is_some()
                    || ParallelInterceptor::third_party_vpn_product(&description).is_some())
            {
                // A userspace WireGuard adapter (NordLynx and friends) has no tunnel
                // IfType, so without this it lists as "other" and
                // `manual_adapter_unusable_reason` lets the user bind to it.
                "tunnel"
            } else {
                if_type_kind
            }
            .to_string();

            out.push(NetworkAdapterInfo {
                guid,
                friendly_name,
                description,
                if_index,
                is_up,
                is_default_route: default_route_if_index
                    .is_some_and(|idx| if_index == idx || adapter.Ipv6IfIndex == idx),
                kind,
            });

            current = adapter.Next;
        }

        Ok(out)
    }
}

pub fn preflight_binding(
    binding_preference: Option<AdapterBindingPreference>,
) -> VpnResult<BindingPreflightInfo> {
    preflight_binding_inner(binding_preference, false)
}

pub fn preflight_binding_for_connect(
    binding_preference: Option<AdapterBindingPreference>,
) -> VpnResult<BindingPreflightInfo> {
    preflight_binding_inner(binding_preference, true)
}

fn preflight_binding_inner(
    binding_preference: Option<AdapterBindingPreference>,
    repair_winpkfilter_binding: bool,
) -> VpnResult<BindingPreflightInfo> {
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.binding_preference = binding_preference;
    interceptor.repair_winpkfilter_binding = repair_winpkfilter_binding;

    let result = interceptor.find_adapters("SwiftTunnel", 0);
    Ok(binding_preflight_result(&mut interceptor, &result))
}

fn binding_preflight_result(
    interceptor: &mut ParallelInterceptor,
    result: &VpnResult<()>,
) -> BindingPreflightInfo {
    let status = match (&result, interceptor.last_validation_result.as_str()) {
        (Ok(_), _) => "ok",
        (_, "ambiguous_requires_user_choice") => "ambiguous",
        _ => "unrecoverable",
    };

    if interceptor.binding_reason.is_empty() {
        interceptor.binding_reason = match status {
            "ok" => "Split tunnel adapter binding validated.".to_string(),
            "ambiguous" => {
                "SwiftTunnel needs a one-time adapter choice for this network.".to_string()
            }
            _ => "SwiftTunnel could not validate a split-tunnel-capable adapter.".to_string(),
        };
    }

    validated_binding_preflight(
        BindingPreflightInfo {
            status: status.to_string(),
            reason: interceptor.binding_reason.clone(),
            network_signature: interceptor
                .active_network_signature
                .clone()
                .unwrap_or_else(|| "unresolved".to_string()),
            route_resolution_source: interceptor.default_route_source.as_str().to_string(),
            route_resolution_target_ip: interceptor
                .default_route_target_ip
                .map(|ip| ip.to_string()),
            resolved_if_index: interceptor.default_route_if_index,
            recommended_guid: interceptor.recommended_adapter_guid.clone(),
            cached_override_used: interceptor.cached_override_used,
            binding_stage: Some(interceptor.binding_stage.clone()),
            candidates: interceptor.binding_candidates.clone(),
        },
        result,
    )
}

fn validated_binding_preflight(
    mut info: BindingPreflightInfo,
    result: &VpnResult<()>,
) -> BindingPreflightInfo {
    if result
        .as_ref()
        .err()
        .is_some_and(|error| ParallelInterceptor::is_binding_check_timeout(&error.to_string()))
    {
        // A timed-out check cannot establish an adapter conflict. Preserve a
        // retryable failure instead of asking the player to change networks.
        info.status = "unrecoverable".into();
        info.binding_stage = Some("binding_check_timeout".into());
        info.reason =
            "The network adapter check took too long. Wait a moment, then try Connect again."
                .into();
        info.recommended_guid = None;
    }
    info.recommended_guid = info.recommended_guid.filter(|guid| {
        info.candidates.iter().any(|candidate| {
            candidate.guid == *guid
                && candidate.is_up
                && candidate.kind != "tunnel"
                && candidate.kind != "loopback"
        })
    });
    info
}

/// Detect whether the current active default route is point-to-point (PPP/PPPoE/WAN).
///
/// This reuses the same route + adapter probes used for split-tunnel adapter binding so
/// relay-path policies can stay aligned with the actual WAN context.
#[inline]
fn infer_point_to_point_default_route(
    next_hop_is_zero: bool,
    interface_is_point_to_point: bool,
    interface_has_wan_ppp_hint: bool,
) -> bool {
    interface_is_point_to_point || (next_hop_is_zero && interface_has_wan_ppp_hint)
}

pub fn is_point_to_point_default_route_context() -> bool {
    let Some((route, source, target_ip)) =
        ParallelInterceptor::get_default_route_info_for_targets(&[])
    else {
        return false;
    };

    let next_hop_is_zero = route.next_hop == 0;
    let (interface_is_point_to_point, interface_has_wan_ppp_hint) =
        ParallelInterceptor::point_to_point_interface_signals(route.if_index)
            .unwrap_or((false, false));
    // Keep zero-next-hop as a secondary signal only when the interface name/description
    // looks WAN/PPP-ish; this avoids over-matching plain gateway-less routes.
    let next_hop_hint_match = next_hop_is_zero && interface_has_wan_ppp_hint;
    let is_point_to_point = infer_point_to_point_default_route(
        next_hop_is_zero,
        interface_is_point_to_point,
        interface_has_wan_ppp_hint,
    );

    if is_point_to_point {
        let next_hop = Ipv4Addr::from(route.next_hop.to_ne_bytes());
        if let Some(target_ip) = target_ip {
            log::info!(
                "Default-route context is point-to-point (if_index={}, next_hop={}, source={}, target={}, interface_point_to_point={}, interface_wan_ppp_hint={}, next_hop_hint_match={})",
                route.if_index,
                next_hop,
                source.as_str(),
                target_ip,
                interface_is_point_to_point,
                interface_has_wan_ppp_hint,
                next_hop_hint_match
            );
        } else {
            log::info!(
                "Default-route context is point-to-point (if_index={}, next_hop={}, source={}, interface_point_to_point={}, interface_wan_ppp_hint={}, next_hop_hint_match={})",
                route.if_index,
                next_hop,
                source.as_str(),
                interface_is_point_to_point,
                interface_has_wan_ppp_hint,
                next_hop_hint_match
            );
        }
    }

    is_point_to_point
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueOverflowMode {
    Bypass = 0,
    Drop = 1,
}

impl QueueOverflowMode {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Drop,
            _ => Self::Bypass,
        }
    }
}

/// Per-worker statistics
#[derive(Default)]
pub struct WorkerStats {
    pub packets_processed: AtomicU64,
    pub packets_tunneled: AtomicU64,
    pub packets_bypassed: AtomicU64,
    pub bytes_tunneled: AtomicU64,
    pub bytes_bypassed: AtomicU64,
    /// This worker's total CPU time, kernel plus user, in 100ns units.
    ///
    /// Sampled on a timer, not per packet. Affinity does not reserve a CPU;
    /// measured CPU time records the work actually competing with the game.
    pub cpu_time_100ns: AtomicU64,
}

/// The whole machine's busy and total CPU time so far, in 100ns units.
///
/// Our own worker figures mean little alone. A worker holding 70% of a core
/// is unremarkable on an idle machine and is the whole story on one that is
/// already saturated, and a frame rate complaint cannot be read without
/// knowing which of those it is.
///
/// Windows counts idle time inside the kernel figure, so busy is total minus
/// idle rather than kernel plus user.
fn system_cpu_time_100ns() -> Option<(u64, u64)> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::GetSystemTimes;

        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: three live locals, written by the call.
        if unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }.is_err() {
            return None;
        }
        let as_u64 = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | (t.dwLowDateTime as u64);
        let total = as_u64(kernel) + as_u64(user);
        Some((total.saturating_sub(as_u64(idle)), total))
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

#[cfg(test)]
fn thread_cpu_time_100ns() -> Option<u64> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};

        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = unsafe {
            GetThreadTimes(
                GetCurrentThread(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        if ok.is_err() {
            return None;
        }
        let as_u64 = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | (t.dwLowDateTime as u64);
        Some(as_u64(kernel) + as_u64(user))
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Shared network throughput stats (readable from GUI)
#[derive(Clone)]
pub struct ThroughputStats {
    /// Bytes sent through VPN tunnel
    pub bytes_tx: Arc<AtomicU64>,
    /// Bytes received through VPN tunnel
    pub bytes_rx: Arc<AtomicU64>,
    /// Bytes sent by tunnel-process flows that SwiftTunnel classified but
    /// passed through to the physical adapter instead of the relay (TCP
    /// without Route Assist, whitelisted-region auto-routing bypass).
    ///
    /// Display/accounting only. Relay health checks must keep reading
    /// `bytes_tx`/`bytes_rx`, which count relay traffic exclusively.
    pub bytes_direct_tx: Arc<AtomicU64>,
    /// Bytes received by tunnel-process flows outside the relay (direct
    /// inbound counterpart of `bytes_direct_tx`).
    pub bytes_direct_rx: Arc<AtomicU64>,
    /// Timestamp when stats were started
    pub started_at: std::time::Instant,
}

impl Default for ThroughputStats {
    fn default() -> Self {
        Self {
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
            bytes_direct_tx: Arc::new(AtomicU64::new(0)),
            bytes_direct_rx: Arc::new(AtomicU64::new(0)),
            started_at: std::time::Instant::now(),
        }
    }
}

impl ThroughputStats {
    /// Reset stats
    pub fn reset(&self) {
        self.bytes_tx.store(0, Ordering::Relaxed);
        self.bytes_rx.store(0, Ordering::Relaxed);
        self.bytes_direct_tx.store(0, Ordering::Relaxed);
        self.bytes_direct_rx.store(0, Ordering::Relaxed);
    }

    /// Get current bytes TX
    pub fn get_bytes_tx(&self) -> u64 {
        self.bytes_tx.load(Ordering::Relaxed)
    }

    /// Get current bytes RX
    pub fn get_bytes_rx(&self) -> u64 {
        self.bytes_rx.load(Ordering::Relaxed)
    }

    /// Get current direct (non-relay) bytes TX for tunnel-process flows
    pub fn get_bytes_direct_tx(&self) -> u64 {
        self.bytes_direct_tx.load(Ordering::Relaxed)
    }

    /// Get current direct (non-relay) bytes RX for tunnel-process flows
    pub fn get_bytes_direct_rx(&self) -> u64 {
        self.bytes_direct_rx.load(Ordering::Relaxed)
    }

    /// Add to TX counter (called when packet sent through tunnel)
    pub fn add_tx(&self, bytes: u64) {
        self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Add to RX counter (called when packet received through tunnel)
    pub fn add_rx(&self, bytes: u64) {
        self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Add to direct TX counter (tunnel-process packet bypassed to physical)
    pub fn add_direct_tx(&self, bytes: u64) {
        self.bytes_direct_tx.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Add to direct RX counter (inbound packet for a tunnel-process flow)
    pub fn add_direct_rx(&self, bytes: u64) {
        self.bytes_direct_rx.fetch_add(bytes, Ordering::Relaxed);
    }
}

// ============================================================================
// THREAD JOIN WITH TIMEOUT
// ============================================================================

/// Timeout for thread join operations during stop()
const THREAD_JOIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Historical shutdown timeouts, retained for testbench/diagnostic compatibility.
static LEAKED_THREADS: AtomicU64 = AtomicU64::new(0);
// Keep timed-out handles until their real exit. Reusing an interceptor's stop
// flag while an old reader/refresher/worker survives can revive the old session.
static STOPPING_THREADS: parking_lot::Mutex<Vec<JoinHandle<()>>> =
    parking_lot::Mutex::new(Vec::new());
static READER_DIRECT_RELAY_FORWARDED: AtomicU64 = AtomicU64::new(0);
static READER_DIRECT_RELAY_ERRORS: AtomicU64 = AtomicU64::new(0);
static READER_DEAD_RELAY_ACTIONS: AtomicU64 = AtomicU64::new(0);

/// Counter for tunneled packets that could not be forwarded intact. This can
/// happen when the captured IPv4 payload is incomplete or larger than the
/// fixed relay/work-item buffers. We drop instead of truncating because a
/// shortened packet can carry an IPv4 total length/checksum that no longer
/// matches the actual bytes forwarded into the relay or NDIS.
static TUNNEL_FORWARDING_DROPS: AtomicU64 = AtomicU64::new(0);

/// Sample-log a tunneled-packet forwarding drop so frequent drops don't spam
/// stlog, but rare/first-time occurrences are visible.
/// Logs the first 5 events and then on each power-of-two boundary
/// (matching the `log_sampled_connect_event` cadence in connection.rs).
fn log_tunnel_forwarding_drop_sampled(reason: &str, observed_len: usize, required_len: usize) {
    let event = TUNNEL_FORWARDING_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
    if event <= 5 || event.is_power_of_two() {
        log::warn!(
            "Tunneled packet dropped before forwarding: {} (observed_len={}, required_len={}, MAX_PACKET_SIZE={}). Event #{}",
            reason,
            observed_len,
            required_len,
            MAX_PACKET_SIZE,
            event
        );
    }
}

fn sample_forward_failure(total: &mut u64) -> bool {
    *total = total.saturating_add(1);
    *total <= 5 || total.is_power_of_two()
}

const V3_NO_INBOUND_WARNING_SECS: u64 = 10;

/// Number of workers whose joins exceeded THREAD_JOIN_TIMEOUT in this process.
pub fn leaked_thread_count() -> u64 {
    LEAKED_THREADS.load(Ordering::Relaxed)
}

/// Join a thread with a timeout using a polling approach
///
/// Since Rust's JoinHandle doesn't have a native timeout, we use a polling strategy:
/// - Check if the thread is finished every 100ms
/// - If timeout is reached, log a warning and return false (thread still running)
/// - This prevents stop() from hanging indefinitely if a thread is stuck
///
/// On timeout, retain the handle without waiting further. Replacement capture
/// remains blocked until that worker's actual exit can be joined.
fn join_with_timeout(handle: JoinHandle<()>, name: &str) -> bool {
    let start = Instant::now();
    let poll_interval = Duration::from_millis(100);

    // First, try to join immediately in case thread already finished
    if handle.is_finished() {
        let _ = handle.join();
        return true;
    }

    // Poll until timeout
    while start.elapsed() < THREAD_JOIN_TIMEOUT {
        if handle.is_finished() {
            let _ = handle.join();
            log::debug!("{} thread joined successfully", name);
            return true;
        }
        thread::sleep(poll_interval);
    }

    // Timeout reached - thread is stuck
    let leaked = LEAKED_THREADS.fetch_add(1, Ordering::Relaxed) + 1;
    log::error!(
        "STABILITY: {} thread did not stop within {:?} - tracking its exit before allowing another capture (total shutdown timeouts: {})",
        name,
        THREAD_JOIN_TIMEOUT,
        leaked
    );

    STOPPING_THREADS.lock().push(handle);

    false
}

pub(crate) fn ensure_interceptor_shutdown_complete() -> VpnResult<()> {
    let mut stopping = STOPPING_THREADS.lock();
    for index in (0..stopping.len()).rev() {
        if stopping[index].is_finished() {
            let handle = stopping.swap_remove(index);
            if handle.join().is_err() {
                log::warn!("A previously stalled network worker exited with a panic");
            } else {
                log::info!("A previously stalled network worker finished stopping");
            }
        }
    }
    if !stopping.is_empty() {
        log::warn!(
            "{} previous network worker(s) are still stopping",
            stopping.len()
        );
        return Err(VpnError::NetworkWorkersStopping);
    }
    Ok(())
}

fn prepare_worker_start(stop_flag: &AtomicBool) -> VpnResult<()> {
    ensure_interceptor_shutdown_complete()?;
    stop_flag.store(false, Ordering::Release);
    Ok(())
}

fn finish_tunnel_mode_cleanup(modes_clean: bool, clear_marker: impl FnOnce()) -> bool {
    // A still-running reader can finish a delayed driver call after the mode
    // snapshot. That snapshot alone is not proof that recovery is unnecessary.
    if !modes_clean || ensure_interceptor_shutdown_complete().is_err() {
        return false;
    }
    clear_marker();
    true
}

#[derive(Debug, Clone)]
struct CommandRunOutput {
    success: bool,
    timed_out: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl CommandRunOutput {
    fn best_error_text(&self) -> Option<&str> {
        let stderr = self.stderr.trim();
        if !stderr.is_empty() {
            return Some(stderr);
        }
        let stdout = self.stdout.trim();
        if !stdout.is_empty() {
            return Some(stdout);
        }
        None
    }

    fn summarize_failure(&self, timeout_secs: u64, command_label: &str) -> String {
        if self.timed_out {
            return format!("{command_label} timed out after {timeout_secs}s.");
        }

        if let Some(text) = self.best_error_text() {
            return text.trim().replace("\r\n", "\n");
        }

        if let Some(code) = self.exit_code {
            return format!(
                "{command_label} exited with code {code} without emitting an error message."
            );
        }

        format!("{command_label} exited without emitting an error message.")
    }
}

/// Parallel packet interceptor
pub struct ParallelInterceptor {
    /// Number of worker threads (typically = CPU cores)
    num_workers: usize,
    /// Lock-free process cache shared by all workers
    process_cache: Arc<LockFreeProcessCache>,
    /// Stop flag
    stop_flag: Arc<AtomicBool>,
    /// Reader thread handle
    reader_handle: Option<JoinHandle<()>>,
    /// Periodic "what is this costing the machine" reporter. See its spawn
    /// site: it only logs, so losing it costs a diagnostic and nothing else.
    monitor_handle: Option<JoinHandle<()>>,
    /// Cache refresher thread handle
    refresher_handle: Option<JoinHandle<()>>,
    /// Physical adapter index
    physical_adapter_idx: Option<usize>,
    /// Physical adapter internal name (GUID) for cross-thread lookup
    physical_adapter_name: Option<String>,
    /// Physical adapter friendly name (e.g., "Ethernet") for offload control
    physical_adapter_friendly_name: Option<String>,
    /// Physical adapter kind (ethernet/wifi/ppp/tunnel/other) for firewall scoping
    physical_adapter_kind: Option<String>,
    /// Physical adapter interface index (IfIndex) for default-route validation
    physical_adapter_if_index: Option<u32>,
    /// Whether we disabled IPv6 on the physical adapter (to restore on cleanup)
    ipv6_was_disabled: bool,
    /// Interface index of the adapter with the default route (for validation)
    default_route_if_index: Option<u32>,
    /// Next-hop of the default route (0.0.0.0 for PPP/point-to-point)
    default_route_next_hop: Option<u32>,
    /// Source of current route resolution used for adapter binding diagnostics.
    default_route_source: DefaultRouteSource,
    /// Target IP used to resolve the current route (if any).
    default_route_target_ip: Option<Ipv4Addr>,
    /// Whether the selected adapter came from an explicit user manual preference.
    manual_binding_active: bool,
    /// Whether the selected adapter came from a remembered Smart Auto override.
    cached_override_used: bool,
    /// Preferred adapter binding for split-tunnel binding.
    binding_preference: Option<AdapterBindingPreference>,
    /// Stable network signature for the active adapter decision.
    active_network_signature: Option<String>,
    /// High-level reason for the current adapter decision.
    binding_reason: String,
    /// Selection stage for the active adapter decision.
    binding_stage: String,
    /// Last validation result recorded by preflight or configure.
    last_validation_result: String,
    /// Ranked candidates from the last adapter-binding decision.
    binding_candidates: Vec<BindingCandidateInfo>,
    /// Recommended adapter GUID from the last binding decision, if any.
    recommended_adapter_guid: Option<String>,
    /// Whether the selected adapter was visible in NDISRD's TCP/IP-bound adapter list.
    selected_adapter_seen_by_ndisrd: bool,
    /// Whether adapter discovery is allowed to enable the WinpkFilter binding.
    ///
    /// Read-only preflight must never attach `nt_ndisrd` while disconnected:
    /// on some Wi-Fi stacks an enabled WinpkFilter LWF with no active reader is
    /// exactly the "internet only works when SwiftTunnel is on" failure mode.
    /// Connect and explicit driver repair keep this enabled so they can attach
    /// the selected adapter right before the tunnel starts.
    repair_winpkfilter_binding: bool,
    /// VPN adapter index
    vpn_adapter_idx: Option<usize>,
    /// Whether interceptor is active
    active: bool,
    /// Per-worker stats
    worker_stats: Vec<Arc<WorkerStats>>,
    /// Shared throughput stats for GUI
    throughput_stats: ThroughputStats,
    /// Context for V3 UDP relay (unencrypted, lowest latency)
    relay_ctx: Option<Arc<super::udp_relay::UdpRelay>>,
    /// Inbound receiver thread handle (reads from UdpRelay)
    inbound_receiver_handle: Option<JoinHandle<()>>,
    /// Set to a non-zero `WorkerPanicCause` discriminant if any internal thread
    /// (inbound receiver, reader, workers) panics or loses its adapter handle.
    /// The connection state machine polls this so a worker failure surfaces as
    /// a real, *cause-specific* error instead of a silently frozen tunnel.
    workers_panic_cause: Arc<AtomicU8>,
    /// Detected game server IPs (for notification purposes)
    detected_game_servers: Arc<parking_lot::RwLock<std::collections::HashSet<std::net::Ipv4Addr>>>,
    /// Flag to trigger immediate cache refresh (set by ETW when game process detected)
    /// This enables instant detection without polling - ExitLag-style efficiency
    refresh_now_flag: Arc<AtomicBool>,
    /// Condvar to wake the cache refresher thread instead of 50ms polling
    refresh_condvar: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    /// Auto-router for automatic relay switching based on game server region
    auto_router: Option<Arc<super::auto_routing::AutoRouter>>,
    /// Queue overflow policy used by reader thread when worker channels are full.
    queue_overflow_mode: Arc<std::sync::atomic::AtomicU8>,
    /// Whether TCP API tunneling is enabled (tunnel TCP from game processes too).
    api_tunneling_enabled: Arc<AtomicBool>,
    /// Whether UDP gameplay from tunnel processes should ride the relay.
    udp_tunneling_enabled: Arc<AtomicBool>,
    /// Last time we attempted to rebind adapters due to default-route changes.
    last_rebind_at: Option<Instant>,
    /// Last default-route probe, see `ROUTE_CHANGE_CHECK_INTERVAL`.
    last_route_check_at: Option<Instant>,
}

impl ParallelInterceptor {
    /// Create new parallel interceptor
    pub fn new(tunnel_apps: Vec<String>) -> Self {
        // Size the worker pool from the physical core count, capped at four.
        // The affinity mask used on startup addresses logical processors.
        let physical_cores = num_cpus::get_physical();
        let num_workers = physical_cores.clamp(1, 4);

        // Record topology and the requested policy. Each worker reports the
        // actual affinity outcome separately; no CPU is reserved for it.
        log::info!(
            "Creating parallel interceptor with {} workers ({} physical cores, {} logical), \
             requesting logical-processor affinity per worker",
            num_workers,
            physical_cores,
            num_cpus::get(),
        );

        let worker_stats: Vec<Arc<WorkerStats>> = (0..num_workers)
            .map(|_| Arc::new(WorkerStats::default()))
            .collect();

        Self {
            num_workers,
            process_cache: Arc::new(LockFreeProcessCache::new(tunnel_apps)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            reader_handle: None,
            monitor_handle: None,
            refresher_handle: None,
            physical_adapter_idx: None,
            physical_adapter_name: None,
            physical_adapter_friendly_name: None,
            physical_adapter_kind: None,
            physical_adapter_if_index: None,
            ipv6_was_disabled: false,
            default_route_if_index: None,
            default_route_next_hop: None,
            default_route_source: DefaultRouteSource::Unresolved,
            default_route_target_ip: None,
            manual_binding_active: false,
            cached_override_used: false,
            binding_preference: None,
            active_network_signature: None,
            binding_reason: "uninitialized".to_string(),
            binding_stage: BindingStage::SmartAuto.as_str().to_string(),
            last_validation_result: "not_run".to_string(),
            binding_candidates: Vec::new(),
            recommended_adapter_guid: None,
            selected_adapter_seen_by_ndisrd: false,
            repair_winpkfilter_binding: true,
            vpn_adapter_idx: None,
            active: false,
            worker_stats,
            throughput_stats: ThroughputStats::default(),
            relay_ctx: None,
            inbound_receiver_handle: None,
            workers_panic_cause: Arc::new(AtomicU8::new(0)),
            detected_game_servers: Arc::new(parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            )),
            refresh_now_flag: Arc::new(AtomicBool::new(false)),
            refresh_condvar: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
            auto_router: None,
            queue_overflow_mode: Arc::new(std::sync::atomic::AtomicU8::new(
                QueueOverflowMode::Bypass as u8,
            )),
            api_tunneling_enabled: Arc::new(AtomicBool::new(false)),
            udp_tunneling_enabled: Arc::new(AtomicBool::new(true)),
            last_rebind_at: None,
            last_route_check_at: None,
        }
    }

    /// Trigger immediate cache refresh (call when ETW detects game process)
    /// This is the key to instant detection without polling
    pub fn trigger_refresh(&self) {
        self.refresh_now_flag.store(true, Ordering::Release);
        // Wake the cache refresher thread via Condvar
        let (lock, cvar) = &*self.refresh_condvar;
        if let Ok(mut signaled) = lock.lock() {
            *signaled = true;
            cvar.notify_one();
        }
    }

    /// Get list of detected game server IPs (for notifications)
    pub fn get_detected_game_servers(&self) -> Vec<std::net::Ipv4Addr> {
        self.detected_game_servers.read().iter().copied().collect()
    }

    /// Clear detected game servers (call on disconnect)
    pub fn clear_detected_game_servers(&self) {
        self.detected_game_servers.write().clear();
    }

    /// Get throughput stats (cloneable, for GUI access)
    pub fn get_throughput_stats(&self) -> ThroughputStats {
        self.throughput_stats.clone()
    }

    /// Get physical adapter name (for UI diagnostics)
    pub fn get_physical_adapter_name(&self) -> Option<String> {
        self.physical_adapter_friendly_name.clone()
    }

    /// Get diagnostic info for UI display.
    pub fn get_diagnostics(&self) -> SplitTunnelDiagnostics {
        let adapter_name = self.physical_adapter_friendly_name.clone();
        let adapter_guid = self
            .physical_adapter_name
            .as_deref()
            .and_then(Self::extract_guid_ascii_lowercase);
        let has_default_route = self.physical_adapter_if_index.is_some()
            && self.default_route_if_index.is_some()
            && self.physical_adapter_if_index == self.default_route_if_index;

        // Sum up stats from all workers
        let mut tunneled = 0u64;
        let mut bypassed = 0u64;
        for stats in &self.worker_stats {
            tunneled += stats.packets_tunneled.load(Ordering::Relaxed);
            bypassed += stats.packets_bypassed.load(Ordering::Relaxed);
        }

        SplitTunnelDiagnostics {
            adapter_name,
            adapter_guid,
            selected_if_index: self.physical_adapter_if_index,
            resolved_if_index: self.default_route_if_index,
            has_default_route,
            packets_tunneled: tunneled,
            packets_bypassed: bypassed,
            route_resolution_source: self.default_route_source.as_str().to_string(),
            route_resolution_target_ip: self.default_route_target_ip.map(|ip| ip.to_string()),
            manual_binding_active: self.manual_binding_active,
            binding_reason: self.binding_reason.clone(),
            binding_stage: self.binding_stage.clone(),
            cached_override_used: self.cached_override_used,
            network_signature: self.active_network_signature.clone(),
            last_validation_result: self.last_validation_result.clone(),
            leaked_worker_threads: leaked_thread_count(),
        }
    }

    /// Set UDP relay context for V3 mode (unencrypted relay)
    ///
    /// This allows workers to forward packets directly via UDP relay
    /// without encryption. Used for V3 routing mode (lowest latency).
    pub fn set_relay_context(&mut self, relay: Arc<super::udp_relay::UdpRelay>) {
        log::info!(
            "Set relay context: server={}, session={:016x}",
            relay.relay_addr(),
            relay.session_id_u64()
        );
        self.relay_ctx = Some(relay);
    }

    /// Get the relay context for external use (e.g., inbound receiver)
    pub fn get_relay_context(&self) -> Option<Arc<super::udp_relay::UdpRelay>> {
        self.relay_ctx.clone()
    }

    /// Switch the relay server address for auto-routing.
    /// This atomically updates the relay address that all workers use.
    /// Workers will send their next packet to the new address.
    pub fn switch_relay_addr(&self, new_addr: std::net::SocketAddr) -> bool {
        if let Some(ref relay) = self.relay_ctx {
            relay.switch_relay(new_addr);
            true
        } else {
            log::warn!("Cannot switch relay: no relay context set");
            false
        }
    }

    /// Get the current relay address (for auto-routing comparison)
    pub fn current_relay_addr(&self) -> Option<std::net::SocketAddr> {
        self.relay_ctx.as_ref().map(|r| r.relay_addr())
    }

    /// Set the auto-router for automatic relay switching based on game server region
    pub fn set_auto_router(&mut self, router: Arc<super::auto_routing::AutoRouter>) {
        self.auto_router = Some(router);
    }

    pub fn set_queue_overflow_mode(&mut self, mode: QueueOverflowMode) {
        self.queue_overflow_mode
            .store(mode as u8, Ordering::Relaxed);
        log::info!("Queue overflow mode set to {:?}", mode);
    }

    /// Enable or disable TCP API tunneling.
    ///
    /// When enabled, TCP traffic from tunnel apps (e.g. Roblox) will also be
    /// routed through the VPN relay, not just UDP. This is useful for tunneling
    /// game API/matchmaking calls that use HTTPS.
    pub fn set_api_tunneling_enabled(&self, enabled: bool) {
        self.api_tunneling_enabled.store(enabled, Ordering::Relaxed);
        log::info!("API tunneling (TCP) set to {}", enabled);
    }

    /// Enable or disable UDP gameplay tunneling.
    ///
    /// Route Assist keeps this enabled. Country-ban bypass can disable it so
    /// Roblox discovery/login traffic uses the relay while gameplay stays direct.
    pub fn set_udp_tunneling_enabled(&self, enabled: bool) {
        self.udp_tunneling_enabled.store(enabled, Ordering::Relaxed);
        log::info!("UDP gameplay tunneling set to {}", enabled);
    }

    /// Check if driver is available
    pub fn check_driver_available() -> bool {
        match ndisapi::Ndisapi::new("NDISRD") {
            Ok(driver) => {
                // Log the installed driver version so that "tunnel works fine"
                // vs. "read_packets fails with 0x80070057 on Realtek" can be
                // correlated with driver version in support logs. Minimum
                // tested-compatible version is 3.6.2 (what we ship). If
                // someone's machine has an older ndisrd.sys from a previous
                // product, we still return true (the driver opens fine), but
                // the warning makes the mismatch visible.
                match driver.get_version() {
                    Ok(version) => {
                        // Minimum shipped-and-tested version. Single source
                        // of truth lives in `winpkfilter::MIN_DRIVER_VERSION`
                        // — keep them in sync via that constant so bumps
                        // only need one edit, and so the self-test /
                        // auto-install paths all agree on the floor.
                        let min = super::winpkfilter::MIN_DRIVER_VERSION;
                        let installed = (version.major, version.minor, version.revision);
                        if installed < min {
                            log::warn!(
                                "Windows Packet Filter driver is older than expected: installed {}.{}.{}, SwiftTunnel ships with {}.{}.{}. \
                                 Reader may return ERROR_INVALID_PARAMETER on some adapters — consider reinstalling.",
                                version.major,
                                version.minor,
                                version.revision,
                                min.0,
                                min.1,
                                min.2
                            );
                        } else {
                            log::info!(
                                "Windows Packet Filter driver available (version {}.{}.{})",
                                version.major,
                                version.minor,
                                version.revision
                            );
                        }
                    }
                    Err(e) => {
                        // get_version failing is itself a signal that the
                        // driver is healthy enough to open but has a broken
                        // IOCTL path — log and continue.
                        log::warn!(
                            "Windows Packet Filter driver available but version query failed: {}",
                            e
                        );
                    }
                }
                true
            }
            Err(e) => {
                log::warn!("Windows Packet Filter driver not available: {}", e);
                false
            }
        }
    }

    /// Initialize interceptor
    pub fn initialize(&mut self) -> VpnResult<()> {
        if !Self::check_driver_available() {
            return Err(VpnError::SplitTunnelNotAvailable);
        }
        log::info!("Parallel interceptor initialized");
        Ok(())
    }

    /// Configure with VPN adapter
    pub fn configure(
        &mut self,
        vpn_adapter_name: &str,
        tunnel_apps: Vec<String>,
        vpn_adapter_luid: u64,
        binding_preference: Option<AdapterBindingPreference>,
    ) -> VpnResult<()> {
        log::info!(
            "Configuring parallel interceptor for VPN adapter: {} (LUID: {})",
            vpn_adapter_name,
            vpn_adapter_luid
        );

        self.binding_preference = binding_preference.map(|mut preference| {
            preference.guid = preference.guid.to_ascii_lowercase();
            preference
        });
        if let Some(ref preference) = self.binding_preference {
            log::info!(
                "Adapter binding preference set: {} ({:?})",
                preference.guid,
                preference.source
            );
        }

        // Update tunnel apps in cache
        Arc::get_mut(&mut self.process_cache)
            .ok_or_else(|| VpnError::SplitTunnel("Cache in use".to_string()))?
            .set_tunnel_apps(tunnel_apps);

        // Retry adapter detection with progressive backoff
        // The Wintun adapter may not be immediately visible to NDIS after creation,
        // especially when the app is launched via UAC elevation (v0.9.11+)
        // On some systems, Windows networking APIs need time to recognize new adapters
        const MAX_RETRIES: u32 = 5;
        const RETRY_DELAYS_MS: [u64; 5] = [500, 750, 1000, 1500, 2000]; // Progressive backoff

        let mut last_error = String::new();

        for attempt in 1..=MAX_RETRIES {
            match self.find_adapters(vpn_adapter_name, vpn_adapter_luid) {
                Ok(()) => {
                    if attempt > 1 {
                        log::info!(
                            "Adapter detection succeeded on attempt {} (after {}ms total delay)",
                            attempt,
                            RETRY_DELAYS_MS[..attempt as usize - 1].iter().sum::<u64>()
                        );
                    } else {
                        log::info!("Adapter detection succeeded on first attempt");
                    }
                    return Ok(());
                }
                Err(e) => {
                    last_error = e.to_string();
                    if attempt < MAX_RETRIES {
                        let delay = RETRY_DELAYS_MS[attempt as usize - 1];
                        log::warn!(
                            "Adapter detection failed (attempt {}/{}): {}. Retrying in {}ms...",
                            attempt,
                            MAX_RETRIES,
                            e,
                            delay
                        );
                        std::thread::sleep(std::time::Duration::from_millis(delay));
                    }
                }
            }
        }

        // Final error with diagnostic info
        log::error!(
            "Adapter detection failed after {} attempts (total wait: {}ms). Last error: {}",
            MAX_RETRIES,
            RETRY_DELAYS_MS.iter().sum::<u64>(),
            last_error
        );
        log::error!(
            "This may indicate the Wintun adapter was not created successfully, or Windows networking APIs are slow to update."
        );

        Err(VpnError::SplitTunnel(format!(
            "Failed to find VPN adapter after {} attempts: {}",
            MAX_RETRIES, last_error
        )))
    }

    /// Get the interface index that has the default route (0.0.0.0/0)
    /// This ensures we intercept the correct adapter even on multi-NIC systems
    #[allow(dead_code)]
    fn select_default_route_interface_index<I>(rows: I) -> Option<(u32, u32, u32)>
    where
        I: IntoIterator<Item = (u32, u32, u32, u32, u32)>,
    {
        let mut best: Option<(u32, u32, u32)> = None; // (if_index, metric, next_hop)

        for (dest, mask, next_hop, if_index, metric) in rows {
            if dest != 0 || mask != 0 {
                continue;
            }
            if best.is_none_or(|(_, best_metric, _)| metric < best_metric) {
                best = Some((if_index, metric, next_hop));
            }
        }

        best
    }

    #[allow(dead_code)]
    fn parse_interface_index_output(output: &str) -> Option<u32> {
        output.lines().find_map(|line| {
            line.split_whitespace()
                .find_map(|token| token.parse::<u32>().ok())
        })
    }

    fn extract_guid_str_from_internal_name(internal_name: &str) -> Option<&str> {
        fn is_guid_ascii(bytes: &[u8]) -> bool {
            if bytes.len() != 36 {
                return false;
            }
            const DASH_POS: [usize; 4] = [8, 13, 18, 23];
            for (i, &b) in bytes.iter().enumerate() {
                if DASH_POS.contains(&i) {
                    if b != b'-' {
                        return false;
                    }
                    continue;
                }
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
            true
        }

        let bytes = internal_name.as_bytes();

        // Fast path: `{GUID}` anywhere inside the adapter name.
        for (open_idx, &b) in bytes.iter().enumerate() {
            if b != b'{' {
                continue;
            }
            let Some(close_rel) = bytes[open_idx + 1..].iter().position(|&b| b == b'}') else {
                continue;
            };
            let close_idx = open_idx + 1 + close_rel;
            let inner = &bytes[open_idx + 1..close_idx];
            if is_guid_ascii(inner) {
                // ASCII indices are always valid UTF-8 boundaries.
                return internal_name.get(open_idx + 1..close_idx);
            }
        }

        // Fallback: raw GUID without braces somewhere in the string.
        for start in 0..=bytes.len().saturating_sub(36) {
            let candidate = &bytes[start..start + 36];
            if is_guid_ascii(candidate) {
                return internal_name.get(start..start + 36);
            }
        }

        None
    }

    fn extract_guid_ascii_lowercase(internal_name: &str) -> Option<String> {
        Self::extract_guid_str_from_internal_name(internal_name)
            .map(|guid| guid.to_ascii_lowercase())
    }

    fn parse_default_route_info_output(output: &str) -> Option<DefaultRouteInfo> {
        let mut tokens = output.split_whitespace();
        let if_index = tokens.next()?.parse::<u32>().ok()?;
        let metric = tokens
            .next()
            .and_then(|t| t.parse::<u32>().ok())
            .unwrap_or(0);
        let next_hop_str = tokens.next().unwrap_or("0.0.0.0");
        let next_hop = next_hop_str
            .parse::<Ipv4Addr>()
            .ok()
            .map(|ip| u32::from_ne_bytes(ip.octets()))
            .unwrap_or(0);
        Some(DefaultRouteInfo {
            if_index,
            metric,
            next_hop,
        })
    }

    fn get_default_route_info_powershell() -> Option<DefaultRouteInfo> {
        // The last resort when the native lookups find no default route, which
        // is exactly what happens for the whole of an outage (cable out, Wi-Fi
        // dropped mid-match). The connected session re-probes every couple of
        // seconds, so without a limit this started a PowerShell process each
        // time, under the driver lock, for as long as the network was down.
        static LAST: parking_lot::Mutex<Option<(Instant, Option<DefaultRouteInfo>)>> =
            parking_lot::Mutex::new(None);
        let mut last = LAST.lock();
        let now = Instant::now();
        if let Some((at, cached)) = *last
            && !powershell_route_fallback_due(Some(at), now)
        {
            return cached;
        }
        let info = Self::get_default_route_info_powershell_uncached();
        *last = Some((now, info));
        info
    }

    fn get_default_route_info_powershell_uncached() -> Option<DefaultRouteInfo> {
        let script = r#"
            $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                Sort-Object @{Expression='RouteMetric';Descending=$false}, @{Expression='InterfaceMetric';Descending=$false} |
                Select-Object -First 1
            if ($route) { "{0} {1} {2}" -f $route.InterfaceIndex, $route.RouteMetric, $route.NextHop }
        "#;
        let output = Self::run_powershell_with_timeout_capture(script, 5);
        if !output.success {
            log::warn!(
                "PowerShell default-route lookup failed: {}",
                output.stderr.trim()
            );
            return None;
        }

        let info = Self::parse_default_route_info_output(&output.stdout);
        if info.is_none() {
            log::warn!(
                "PowerShell default-route lookup returned no parseable info. stdout='{}'",
                output.stdout.trim()
            );
        }
        info
    }

    fn get_best_interface_index_for_ipv4(ip: Ipv4Addr) -> Option<u32> {
        use windows::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
        use windows::Win32::Networking::WinSock::{
            AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN,
        };

        let mut if_index: u32 = 0;
        let ip_octets = ip.octets();
        let sockaddr_in = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip_octets),
                },
            },
            sin_zero: [0; 8],
        };

        let rc = unsafe {
            GetBestInterfaceEx(
                &sockaddr_in as *const SOCKADDR_IN as *const SOCKADDR,
                &mut if_index,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(if_index)
    }

    fn is_interface_oper_up(if_index: u32) -> Option<bool> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
        use windows::Win32::Networking::WinSock::AF_UNSPEC;

        let buffer = query_adapters_addresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_PREFIX)
            .ok()
            .flatten()?;
        unsafe {
            let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !current.is_null() {
                let adapter = &*current;
                let a_if = adapter.Anonymous1.Anonymous.IfIndex;
                let a_ipv6_if = adapter.Ipv6IfIndex;
                if a_if == if_index || a_ipv6_if == if_index {
                    return Some(adapter.OperStatus == IfOperStatusUp);
                }
                current = adapter.Next;
            }
        }
        None
    }

    fn has_wan_or_ppp_name_hint(friendly_name: &str, description: &str) -> bool {
        fn has_hint(value: &str) -> bool {
            let lower = value.to_ascii_lowercase();
            let has_ppp_hint = lower.contains("pppoe")
                || lower.contains("(ppp)")
                || lower.contains(" ppp ")
                || lower.starts_with("ppp ")
                || lower.ends_with(" ppp")
                || lower.contains("point-to-point")
                || lower.contains("point to point");
            has_ppp_hint
                || lower.contains("wan miniport")
                || lower.contains("wan network interface")
                || lower.contains("ndiswan")
                || (lower.contains("wan")
                    && (lower.contains("broadband")
                        || lower.contains("dial-up")
                        || lower.contains("miniport")))
        }

        has_hint(friendly_name) || has_hint(description)
    }

    fn is_point_to_point_interface_type_or_name(
        if_type: u32,
        friendly_name: &str,
        description: &str,
    ) -> bool {
        use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_PPP;

        if if_type == IF_TYPE_PPP {
            return true;
        }

        Self::has_wan_or_ppp_name_hint(friendly_name, description)
    }

    fn point_to_point_interface_signals(if_index: u32) -> Option<(bool, bool)> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::Networking::WinSock::AF_UNSPEC;

        let buffer = query_adapters_addresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_PREFIX)
            .ok()
            .flatten()?;
        unsafe {
            let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !current.is_null() {
                let adapter = &*current;
                let a_if = adapter.Anonymous1.Anonymous.IfIndex;
                let a_ipv6_if = adapter.Ipv6IfIndex;
                if a_if == if_index || a_ipv6_if == if_index {
                    let friendly_name = pwstr_to_string(adapter.FriendlyName);
                    let description = pwstr_to_string(adapter.Description);
                    let has_wan_ppp_hint =
                        Self::has_wan_or_ppp_name_hint(&friendly_name, &description);
                    let is_point_to_point = Self::is_point_to_point_interface_type_or_name(
                        adapter.IfType,
                        &friendly_name,
                        &description,
                    );
                    return Some((is_point_to_point, has_wan_ppp_hint));
                }
                current = adapter.Next;
            }
        }

        None
    }

    fn is_interface_point_to_point(if_index: u32) -> Option<bool> {
        Self::point_to_point_interface_signals(if_index)
            .map(|(is_point_to_point, _)| is_point_to_point)
    }

    fn get_default_route_info_native() -> Option<DefaultRouteInfo> {
        use windows::Win32::Foundation::*;
        use windows::Win32::NetworkManagement::IpHelper::*;
        unsafe {
            // Get routing table size.
            let mut size: u32 = 0;
            let _ = GetIpForwardTable(None, &mut size, false);
            if size == 0 {
                log::warn!("GetIpForwardTable returned zero size");
                return None;
            }

            // Table can grow between calls; retry a few times on buffer resize.
            for attempt in 1..=3 {
                let mut buffer = ip_helper_storage::<MIB_IPFORWARDTABLE>(size);
                let table = buffer.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;

                let rc = GetIpForwardTable(Some(table), &mut size, false);
                if rc == NO_ERROR.0 {
                    let Some(entries) = route_table_rows(&buffer, size as usize) else {
                        log::warn!("Windows returned an invalid IPv4 route table size");
                        return None;
                    };

                    let mut defaults: Vec<DefaultRouteInfo> = entries
                        .iter()
                        .filter_map(|row| {
                            if row.dwForwardDest != 0 || row.dwForwardMask != 0 {
                                return None;
                            }
                            Some(DefaultRouteInfo {
                                if_index: row.dwForwardIfIndex,
                                metric: row.dwForwardMetric1,
                                next_hop: row.dwForwardNextHop,
                            })
                        })
                        .collect();

                    if defaults.is_empty() {
                        log::warn!("No default route found in GetIpForwardTable");
                        return None;
                    }

                    defaults.sort_by_key(|d| d.metric);

                    // Prefer an UP interface if we can determine oper status.
                    let mut first_unknown: Option<DefaultRouteInfo> = None;
                    for d in &defaults {
                        match Self::is_interface_oper_up(d.if_index) {
                            Some(true) => return Some(*d),
                            Some(false) => continue,
                            None => {
                                if first_unknown.is_none() {
                                    first_unknown = Some(*d);
                                }
                            }
                        }
                    }

                    // A stale route through a known-down interface is not a usable fallback.
                    return first_unknown;
                }

                if rc == ERROR_INSUFFICIENT_BUFFER.0 {
                    log::debug!(
                        "GetIpForwardTable buffer grew during read (attempt {}), retrying",
                        attempt
                    );
                    continue;
                }

                log::warn!(
                    "GetIpForwardTable failed with error {} on attempt {}",
                    rc,
                    attempt
                );
                break;
            }
        }

        None
    }

    fn candidate_route_targets(game_targets: &[Ipv4Addr]) -> Vec<(Ipv4Addr, DefaultRouteSource)> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut sorted_game_targets = game_targets.to_vec();
        sorted_game_targets.sort_unstable();
        sorted_game_targets.truncate(8);

        for ip in sorted_game_targets {
            if seen.insert(ip) {
                out.push((ip, DefaultRouteSource::GameRoute));
            }
        }

        for ip in [
            Ipv4Addr::new(128, 116, 1, 1), // Primary Roblox subnet (128.116.0.0/17)
            Ipv4Addr::new(8, 8, 8, 8),     // Google DNS
            Ipv4Addr::new(1, 1, 1, 1),     // Cloudflare DNS
        ] {
            if seen.insert(ip) {
                out.push((ip, DefaultRouteSource::InternetFallback));
            }
        }

        out
    }

    fn get_default_route_info_for_targets(
        game_targets: &[Ipv4Addr],
    ) -> Option<(DefaultRouteInfo, DefaultRouteSource, Option<Ipv4Addr>)> {
        // Sentinel value for gateway-backed routes discovered via GetBestInterfaceEx.
        // Any non-zero value works and keeps strict default-route binding enabled.
        const NEXT_HOP_GATEWAY_SENTINEL: u32 = 1;

        for (ip, source) in Self::candidate_route_targets(game_targets) {
            if let Some(idx) = Self::get_best_interface_index_for_ipv4(ip) {
                // Skip if interface is known to be down
                if Self::is_interface_oper_up(idx) == Some(false) {
                    log::debug!(
                        "GetBestInterfaceEx returned if_index {} for {} but interface is down, trying next",
                        idx,
                        ip
                    );
                    continue;
                }

                // PPP/PPPoE paths often expose WAN pseudo-interfaces where strict IfIndex
                // equality fails even though routing is correct. Mark those as point-to-point
                // so adapter selection can use WAN fallback logic instead of hard-failing.
                let is_point_to_point = Self::is_interface_point_to_point(idx) == Some(true);
                let next_hop = if is_point_to_point {
                    0
                } else {
                    NEXT_HOP_GATEWAY_SENTINEL
                };

                // Logged on change only. This runs on the selection path and
                // was firing ~21x/second: a support log arrived with 905,410
                // copies of this one line, 62% of the file and about 118 MB of
                // it. The interesting event is the adapter *changing*, and
                // repeating the same answer buries everything else.
                log_adapter_selection_if_changed(ip, idx, source.as_str(), is_point_to_point);
                return Some((
                    DefaultRouteInfo {
                        if_index: idx,
                        metric: 0,
                        next_hop,
                    },
                    source,
                    Some(ip),
                ));
            }
        }

        log::warn!(
            "GetBestInterfaceEx failed for all target IPs. Falling back to native table lookup."
        );
        if let Some(info) = Self::get_default_route_info_native() {
            return Some((info, DefaultRouteSource::NativeTableFallback, None));
        }

        Self::get_default_route_info_powershell()
            .filter(|info| Self::is_interface_oper_up(info.if_index) != Some(false))
            .map(|info| (info, DefaultRouteSource::PowerShellFallback, None))
    }

    fn get_default_route_info() -> Option<DefaultRouteInfo> {
        Self::get_default_route_info_for_targets(&[]).map(|(info, _, _)| info)
    }

    fn parse_interface_guid_from_internal_name(internal_name: &str) -> Option<windows::core::GUID> {
        let guid_str = Self::extract_guid_str_from_internal_name(internal_name)?;
        windows::core::GUID::try_from(guid_str).ok()
    }

    fn get_interface_guid_ascii_lowercase_from_if_index(if_index: u32) -> Option<String> {
        use windows::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid,
        };
        use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

        unsafe {
            let mut luid = NET_LUID_LH::default();
            let rc = ConvertInterfaceIndexToLuid(if_index, &mut luid);
            if rc.0 != 0 {
                return None;
            }

            let mut guid = windows::core::GUID::default();
            let rc = ConvertInterfaceLuidToGuid(&luid, &mut guid);
            if rc.0 != 0 {
                return None;
            }

            Some(format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                guid.data1,
                guid.data2,
                guid.data3,
                guid.data4[0],
                guid.data4[1],
                guid.data4[2],
                guid.data4[3],
                guid.data4[4],
                guid.data4[5],
                guid.data4[6],
                guid.data4[7],
            ))
        }
    }

    /// Resolve interface index (IfIndex) from the internal adapter name/friendly alias.
    ///
    /// `ndisapi` adapter names are typically `\\DEVICE\\{GUID}`. We convert GUID -> LUID -> IfIndex
    /// using IP Helper APIs for reliable default-route comparisons.
    fn resolve_adapter_interface_index(internal_name: &str, friendly_name: &str) -> Option<u32> {
        use windows::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToIndex,
            GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        use windows::Win32::Networking::WinSock::AF_INET;
        use windows::core::HSTRING;

        let internal_guid_lc = Self::extract_guid_ascii_lowercase(internal_name);
        let friendly_name_lc = friendly_name.trim().to_ascii_lowercase();

        unsafe {
            if let Some(guid) = Self::parse_interface_guid_from_internal_name(internal_name) {
                let mut luid = NET_LUID_LH::default();
                let rc = ConvertInterfaceGuidToLuid(&guid, &mut luid);
                if rc.0 == 0 {
                    let mut if_index: u32 = 0;
                    let rc = ConvertInterfaceLuidToIndex(&luid, &mut if_index);
                    if rc.0 == 0 {
                        return Some(if_index);
                    }
                }
            }

            if !friendly_name.is_empty() {
                let mut luid = NET_LUID_LH::default();
                let alias = HSTRING::from(friendly_name);
                let rc = ConvertInterfaceAliasToLuid(&alias, &mut luid);
                if rc.0 == 0 {
                    let mut if_index: u32 = 0;
                    let rc = ConvertInterfaceLuidToIndex(&luid, &mut if_index);
                    if rc.0 == 0 {
                        return Some(if_index);
                    }
                }
            }

            let buffer = query_adapters_addresses(AF_INET.0 as u32, GAA_FLAG_INCLUDE_PREFIX)
                .ok()
                .flatten()?;
            let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !current.is_null() {
                let adapter = &*current;

                // Get adapter name (GUID format like {GUID})
                let name = adapter.AdapterName.to_string().unwrap_or_default();

                // Match by exact GUID comparison (strip \DEVICE\ prefix and compare)
                if let Some(ref guid_from_internal) = internal_guid_lc {
                    let guid_from_adapter = Self::extract_guid_ascii_lowercase(&name)
                        .unwrap_or_else(|| {
                            name.trim_matches(|c| c == '{' || c == '}')
                                .to_ascii_lowercase()
                        });
                    if !guid_from_internal.is_empty() && guid_from_internal == &guid_from_adapter {
                        return Some(adapter.Anonymous1.Anonymous.IfIndex);
                    }
                }

                // Fallback matching: our "friendly name" can be an alias (Wi-Fi 2) or a description
                // (TP-Link Wireless USB Adapter #2), depending on which API succeeds.
                if !friendly_name_lc.is_empty() {
                    let desc = pwstr_to_string(adapter.Description);
                    if !desc.is_empty() && desc.trim().to_ascii_lowercase() == friendly_name_lc {
                        return Some(adapter.Anonymous1.Anonymous.IfIndex);
                    }

                    if !adapter.FriendlyName.0.is_null() {
                        let len = (0..)
                            .take_while(|&i| *adapter.FriendlyName.0.add(i) != 0)
                            .count();
                        let friendly_slice =
                            std::slice::from_raw_parts(adapter.FriendlyName.0, len);
                        let adapter_friendly = String::from_utf16_lossy(friendly_slice);
                        if !adapter_friendly.is_empty()
                            && adapter_friendly.trim().to_ascii_lowercase() == friendly_name_lc
                        {
                            return Some(adapter.Anonymous1.Anonymous.IfIndex);
                        }
                    }
                }

                current = adapter.Next;
            }
        }

        None
    }

    /// Internal adapter detection logic
    ///
    /// Identifies adapters by:
    /// 1. LUID matching (most reliable - directly identifies our Wintun adapter)
    /// 2. Name matching (friendly name or internal name contains "swifttunnel" or "wintun")
    /// 3. Default route matching (prioritize adapter with default route)
    fn score_physical_candidate(
        friendly_name: &str,
        adapter_idx: usize,
        has_default_route: bool,
    ) -> Option<i32> {
        // If we couldn't resolve a friendly name, only keep this adapter if it
        // has the active default route. This preserves reliability for PPPoE/WAN
        // setups while avoiding random unknown adapters.
        if friendly_name.is_empty() && !has_default_route {
            return None;
        }

        let friendly_lower = friendly_name.to_lowercase();
        let is_wan_like = Self::is_wan_like_friendly_name(friendly_name);
        let mut score = 0;

        if has_default_route {
            score += 1000; // Massive bonus - this is the active internet path
        }

        if !has_default_route && is_wan_like {
            // Synthetic WAN adapters frequently appear in NDIS enumeration even when
            // they are not carrying user traffic. Keep them as a last-resort fallback.
            score -= 200;

            // If we're forced to pick WAN pseudo-interfaces, prefer IPv4 payload path.
            // Typical ordering on affected systems: (BH), (IPv6), (IP).
            if friendly_lower.contains("(ip)") && !friendly_lower.contains("(ipv6)") {
                score += 80;
            }
            if friendly_lower.contains("(bh)") {
                score -= 40;
            }
            if friendly_lower.contains("(ipv6)") {
                score -= 60;
            }
        }

        if friendly_lower.contains("ethernet")
            || friendly_lower.contains("intel")
            || friendly_lower.contains("realtek")
            || friendly_lower.contains("broadcom")
        {
            score += 100;
        }
        if friendly_lower.contains("wi-fi")
            || friendly_lower.contains("wifi")
            || friendly_lower.contains("wireless")
        {
            score += 80; // WiFi is common for laptops
        }

        if !friendly_name.is_empty() {
            score += 50;
        }

        score += (10 - adapter_idx.min(10)) as i32;
        Some(score)
    }

    fn is_wan_like_friendly_name(friendly_name: &str) -> bool {
        let friendly_lower = friendly_name.to_ascii_lowercase();
        friendly_lower.contains("wan miniport")
            || friendly_lower.contains("wan network interface")
            || friendly_lower.starts_with("wan ")
    }

    fn is_point_to_point_candidate(candidate: &PhysicalCandidate) -> bool {
        candidate.kind == "ppp"
            || Self::has_wan_or_ppp_name_hint(&candidate.friendly_name, &candidate.description)
            || Self::is_wan_like_friendly_name(&candidate.friendly_name)
    }

    fn is_ipv4_wan_candidate(candidate: &PhysicalCandidate) -> bool {
        let label =
            format!("{} {}", candidate.friendly_name, candidate.description).to_ascii_lowercase();
        Self::is_point_to_point_candidate(candidate)
            && label.contains("(ip)")
            && !label.contains("(ipv6)")
            && !label.contains("(bh)")
    }

    fn adapter_kind_from_if_type(if_type: u32) -> &'static str {
        use windows::Win32::NetworkManagement::IpHelper::{
            IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK,
            IF_TYPE_TUNNEL,
        };

        match if_type {
            IF_TYPE_IEEE80211 => "wifi",
            IF_TYPE_ETHERNET_CSMACD => "ethernet",
            IF_TYPE_PPP => "ppp",
            IF_TYPE_SOFTWARE_LOOPBACK => "loopback",
            IF_TYPE_TUNNEL => "tunnel",
            _ => "other",
        }
    }

    /// Product name of a known third-party VPN, if `label` names one of its adapters.
    ///
    /// Classification has to be by product name because IfType does not identify
    /// these. A userspace WireGuard tunnel installs as an ordinary virtual
    /// miniport, not `IF_TYPE_TUNNEL`, so `adapter_kind_from_if_type` calls it
    /// "other" and it competes with real NICs for the binding.
    ///
    /// NordLynx is the case that reached support: NordVPN's WireGuard adapter is
    /// named "NordLynx", which contains none of "nordvpn", "wireguard", "vpn",
    /// "tunnel" or "virtual", so every check we had missed it. It owned the
    /// default route, scored +1000 for that, and was offered as the RECOMMENDED
    /// adapter -- one that manual selection would then refuse.
    ///
    /// `label` may be a friendly name or a device description; callers should try
    /// both. Only brand strings live here, never bare "tunnel"/"wintun", so our
    /// own adapter ("SwiftTunnel", description "Wintun Userspace Tunnel") can
    /// never match.
    fn third_party_vpn_product(label: &str) -> Option<&'static str> {
        const PRODUCTS: &[(&str, &str)] = &[
            ("nordlynx", "NordVPN"),
            ("nordvpn", "NordVPN"),
            ("expressvpn", "ExpressVPN"),
            ("lightway", "ExpressVPN"),
            ("surfshark", "Surfshark"),
            ("proton", "Proton VPN"),
            ("mullvad", "Mullvad"),
            ("private internet", "Private Internet Access"),
            ("cyberghost", "CyberGhost"),
            ("windscribe", "Windscribe"),
            ("tunnelbear", "TunnelBear"),
            ("hotspot shield", "Hotspot Shield"),
            ("hide.me", "hide.me"),
            ("torguard", "TorGuard"),
            ("ivpn", "IVPN"),
            ("atlas vpn", "Atlas VPN"),
            ("urban vpn", "Urban VPN"),
            ("cloudflare warp", "Cloudflare WARP"),
            ("radmin", "Radmin VPN"),
            ("famatech", "Radmin VPN"),
            ("hamachi", "Hamachi"),
            ("zerotier", "ZeroTier"),
            ("tailscale", "Tailscale"),
            ("wireguard", "WireGuard"),
            ("openvpn", "OpenVPN"),
            ("tap-windows", "OpenVPN"),
        ];

        let label_lower = label.to_ascii_lowercase();
        PRODUCTS
            .iter()
            .find(|(needle, _)| label_lower.contains(needle))
            .map(|(_, product)| *product)
    }

    fn get_adapter_details_for_if_index(if_index: u32) -> Option<(String, String, String)> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::Networking::WinSock::AF_UNSPEC;

        let buffer = query_adapters_addresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_PREFIX)
            .ok()
            .flatten()?;
        unsafe {
            let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !current.is_null() {
                let adapter = &*current;
                let a_if = adapter.Anonymous1.Anonymous.IfIndex;
                let a_ipv6_if = adapter.Ipv6IfIndex;
                if a_if == if_index || a_ipv6_if == if_index {
                    return Some((
                        pwstr_to_string(adapter.FriendlyName),
                        pwstr_to_string(adapter.Description),
                        Self::adapter_kind_from_if_type(adapter.IfType).to_string(),
                    ));
                }
                current = adapter.Next;
            }
        }

        None
    }

    fn is_bridge_or_hypervisor_owner(friendly_name: &str, description: &str, kind: &str) -> bool {
        let combined = format!("{friendly_name} {description}").to_ascii_lowercase();
        kind == "tunnel"
            || combined.contains("hyper-v")
            || combined.contains("vethernet")
            || combined.contains("vmware")
            || combined.contains("virtualbox")
            || combined.contains("network bridge")
            || combined.contains("bridge")
            || combined.contains("npcap")
            || combined.contains("container")
            || combined.contains("wsl")
            || combined.contains("switch")
    }

    fn list_up_adapter_guids_for_signature() -> Vec<String> {
        let mut guids: Vec<String> = list_network_adapters()
            .unwrap_or_default()
            .into_iter()
            .filter(|adapter| adapter.is_up)
            .map(|adapter| adapter.guid)
            .collect();
        guids.sort();
        guids
    }

    fn build_network_signature(
        source: DefaultRouteSource,
        default_route_if_index: Option<u32>,
        default_route_next_hop: Option<u32>,
    ) -> String {
        let if_index = default_route_if_index
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".to_string());
        let next_hop = default_route_next_hop
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".to_string());
        let up_adapters = Self::list_up_adapter_guids_for_signature().join(",");
        format!(
            "source={};if_index={};next_hop={};up={}",
            source.as_str(),
            if_index,
            next_hop,
            up_adapters
        )
    }

    fn select_bridge_sibling_candidate(
        candidates: &[PhysicalCandidate],
    ) -> Option<&PhysicalCandidate> {
        let viable: Vec<&PhysicalCandidate> = candidates
            .iter()
            .filter(|candidate| candidate.is_up != Some(false))
            .filter(|candidate| candidate.kind != "loopback")
            .filter(|candidate| candidate.kind != "tunnel")
            .filter(|candidate| !Self::is_wan_like_friendly_name(&candidate.friendly_name))
            .collect();

        if viable.len() == 1 {
            return viable.into_iter().next();
        }

        None
    }

    fn should_try_bridge_sibling_after_binding_check(
        route_owner_bridge_like: bool,
        default_route_binding_error: Option<&VpnError>,
    ) -> bool {
        if !route_owner_bridge_like {
            return false;
        }

        match default_route_binding_error {
            None => true,
            Some(err) => {
                let details = err.to_string();
                Self::is_winpkfilter_binding_missing_failure(&details)
                    || Self::is_winpkfilter_binding_disabled_failure(&details)
                    // Unknown is not the same as unusable. See
                    // `is_binding_check_timeout`.
                    || Self::is_binding_check_timeout(&details)
            }
        }
    }

    fn should_try_route_owner_fallback_after_binding_check(
        default_route_binding_error: Option<&VpnError>,
    ) -> bool {
        match default_route_binding_error {
            None => true,
            Some(err) => {
                let details = err.to_string();
                Self::is_winpkfilter_binding_missing_failure(&details)
                    || Self::is_winpkfilter_binding_disabled_failure(&details)
                    // A check that never returned must not be what rules the
                    // real adapter out. See `is_binding_check_timeout`.
                    || Self::is_binding_check_timeout(&details)
            }
        }
    }

    fn normalize_binding_match_value(value: &str) -> Option<String> {
        let normalized = value.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    }

    fn select_route_owner_named_candidate<'a>(
        candidates: &'a [PhysicalCandidate],
        route_owner: Option<&(String, String, String, bool)>,
    ) -> Option<&'a PhysicalCandidate> {
        let (owner_friendly_name, owner_description, _, _) = route_owner?;

        let owner_labels: BTreeSet<String> = [
            Self::normalize_binding_match_value(owner_friendly_name),
            Self::normalize_binding_match_value(owner_description),
        ]
        .into_iter()
        .flatten()
        .collect();

        if owner_labels.is_empty() {
            return None;
        }

        let mut matches: Vec<&PhysicalCandidate> = candidates
            .iter()
            .filter(|candidate| candidate.is_up != Some(false))
            .filter(|candidate| {
                Self::normalize_binding_match_value(&candidate.friendly_name)
                    .is_some_and(|value| owner_labels.contains(&value))
                    || Self::normalize_binding_match_value(&candidate.description)
                        .is_some_and(|value| owner_labels.contains(&value))
            })
            .collect();

        if matches.len() == 1 {
            return matches.pop();
        }

        matches.sort_by_key(|candidate| candidate.score);
        matches.reverse();

        let best = matches.first().copied()?;
        let ambiguous_top_score = matches
            .iter()
            .skip(1)
            .any(|candidate| candidate.score == best.score);
        if ambiguous_top_score {
            return None;
        }

        Some(best)
    }

    fn select_single_viable_candidate(
        candidates: &[PhysicalCandidate],
    ) -> Option<&PhysicalCandidate> {
        let viable: Vec<&PhysicalCandidate> = candidates
            .iter()
            .filter(|candidate| candidate.is_up != Some(false))
            .filter(|candidate| candidate.kind != "loopback")
            .filter(|candidate| candidate.kind != "tunnel")
            .filter(|candidate| candidate.kind != "ppp")
            .filter(|candidate| {
                !Self::has_wan_or_ppp_name_hint(&candidate.friendly_name, &candidate.description)
            })
            .filter(|candidate| {
                !candidate.friendly_name.trim().is_empty() || candidate.if_index.is_some()
            })
            .collect();

        if viable.len() == 1 {
            return viable.into_iter().next();
        }

        None
    }

    fn to_binding_candidate_info(
        candidate: &PhysicalCandidate,
        default_route_if_index: Option<u32>,
        stage: BindingStage,
        reason: &str,
    ) -> BindingCandidateInfo {
        BindingCandidateInfo {
            guid: candidate.guid.clone(),
            friendly_name: candidate.friendly_name.clone(),
            description: candidate.description.clone(),
            if_index: candidate.if_index,
            is_up: candidate.is_up != Some(false),
            is_default_route: candidate.if_index.is_some()
                && default_route_if_index.is_some()
                && candidate.if_index == default_route_if_index,
            kind: candidate.kind.clone(),
            stage: stage.as_str().to_string(),
            reason: reason.to_string(),
            score: candidate.score,
        }
    }

    fn should_allow_virtual_default_route_candidate(
        is_virtual: bool,
        adapter_if_index: Option<u32>,
        default_route_if_index: Option<u32>,
        has_explicit_preference: bool,
    ) -> bool {
        is_virtual
            && !has_explicit_preference
            && adapter_if_index.is_some()
            && default_route_if_index.is_some()
            && adapter_if_index == default_route_if_index
    }

    fn select_best_physical_candidate(
        candidates: &[PhysicalCandidate],
        default_route_if_index: Option<u32>,
        strict_default_route: bool,
    ) -> Option<&PhysicalCandidate> {
        if candidates.is_empty() {
            return None;
        }

        // A known-down adapter cannot carry traffic, even when every candidate
        // is down. Unknown status remains eligible for WAN/driver compatibility.
        let is_allowed = |c: &&PhysicalCandidate| c.is_up != Some(false);

        // If this looks like a normal gateway-backed default route, we should bind ONLY to the
        // physical adapter that matches the default-route IfIndex. Falling back to a non-default
        // adapter is a common cause of "connected but no tunneled traffic" on multi-NIC systems.
        if strict_default_route {
            let def_idx = default_route_if_index?;
            return candidates
                .iter()
                .filter(is_allowed)
                .filter(|c| c.if_index == Some(def_idx))
                .max_by_key(|c| c.score);
        }

        candidates.iter().filter(is_allowed).max_by_key(|c| c.score)
    }

    fn select_best_physical_candidate_with_wan_fallback(
        candidates: &[PhysicalCandidate],
        default_route_if_index: Option<u32>,
        strict_default_route: bool,
    ) -> (Option<&PhysicalCandidate>, bool) {
        let selected = Self::select_best_physical_candidate(
            candidates,
            default_route_if_index,
            strict_default_route,
        );
        if selected.is_some() || !strict_default_route || default_route_if_index.is_none() {
            return (selected, false);
        }

        // Some environments (especially PPP/WAN stacks) only expose WAN pseudo-adapters
        // through ndisapi while the routing table's default IfIndex points to the parent
        // NIC. In that case, strict equality would always fail and block interception.
        let wan_only_candidates = !candidates.is_empty()
            && candidates
                .iter()
                .all(|c| Self::is_wan_like_friendly_name(&c.friendly_name));
        if !wan_only_candidates {
            return (None, false);
        }

        (
            Self::select_best_physical_candidate(candidates, default_route_if_index, false),
            true,
        )
    }

    fn select_point_to_point_wan_candidate(
        candidates: &[PhysicalCandidate],
    ) -> Option<&PhysicalCandidate> {
        if candidates.is_empty() {
            return None;
        }

        let is_allowed = |c: &&PhysicalCandidate| c.is_up != Some(false);

        candidates
            .iter()
            .filter(is_allowed)
            .filter(|c| Self::is_ipv4_wan_candidate(c))
            .max_by_key(|c| c.score)
            .or_else(|| {
                candidates
                    .iter()
                    .filter(is_allowed)
                    .filter(|c| Self::is_point_to_point_candidate(c))
                    .max_by_key(|c| c.score)
            })
    }

    fn select_best_physical_candidate_with_preference<'a>(
        candidates: &'a [PhysicalCandidate],
        default_route_if_index: Option<u32>,
        strict_default_route: bool,
        binding_preference: Option<&AdapterBindingPreference>,
    ) -> (Option<&'a PhysicalCandidate>, bool, bool) {
        if let Some(preference) = binding_preference {
            let preferred = candidates
                .iter()
                .filter(|candidate| candidate.is_up != Some(false))
                .filter(|c| {
                    Self::extract_guid_ascii_lowercase(&c.internal_name).as_deref()
                        == Some(preference.guid.as_str())
                })
                .max_by_key(|c| c.score);
            if preferred.is_some() {
                return (preferred, false, true);
            }
        }

        let (selected, used_wan_only_fallback) =
            Self::select_best_physical_candidate_with_wan_fallback(
                candidates,
                default_route_if_index,
                strict_default_route,
            );
        (selected, used_wan_only_fallback, false)
    }

    fn find_adapters(&mut self, vpn_adapter_name: &str, vpn_adapter_luid: u64) -> VpnResult<()> {
        self.binding_candidates.clear();
        self.recommended_adapter_guid = None;
        self.selected_adapter_seen_by_ndisrd = false;

        // Get default route interface first - this is the adapter we MUST intercept
        let observed_game_targets: Vec<Ipv4Addr> =
            self.detected_game_servers.read().iter().copied().collect();
        let default_route_with_source =
            Self::get_default_route_info_for_targets(&observed_game_targets);
        let default_route = default_route_with_source.map(|(info, _, _)| info);
        let default_route_if_index = default_route.map(|d| d.if_index);
        let default_route_next_hop = default_route.map(|d| d.next_hop);
        self.default_route_source = default_route_with_source
            .map(|(_, source, _)| source)
            .unwrap_or(DefaultRouteSource::Unresolved);
        self.default_route_target_ip = default_route_with_source.and_then(|(_, _, ip)| ip);
        self.default_route_if_index = default_route_if_index;
        self.default_route_next_hop = default_route_next_hop;
        self.active_network_signature = Some(Self::build_network_signature(
            self.default_route_source,
            default_route_if_index,
            default_route_next_hop,
        ));

        let default_route_owner = default_route_if_index
            .and_then(Self::get_adapter_details_for_if_index)
            .map(|(friendly_name, description, kind)| {
                let bridge_like =
                    Self::is_bridge_or_hypervisor_owner(&friendly_name, &description, &kind);
                (friendly_name, description, kind, bridge_like)
            });
        let point_to_point_default_route = default_route_if_index
            .and_then(Self::point_to_point_interface_signals)
            .map(
                |(interface_is_point_to_point, interface_has_wan_ppp_hint)| {
                    infer_point_to_point_default_route(
                        default_route_next_hop == Some(0),
                        interface_is_point_to_point,
                        interface_has_wan_ppp_hint,
                    )
                },
            )
            .unwrap_or_else(|| {
                default_route_owner
                    .as_ref()
                    .is_some_and(|(friendly_name, description, kind, _)| {
                        *kind == "ppp" || Self::has_wan_or_ppp_name_hint(friendly_name, description)
                    })
                    && default_route_next_hop == Some(0)
            });
        // Treat gateway-backed default routes as "strict". PPP/point-to-point default routes
        // often have next-hop 0.0.0.0 and map to a WAN/PPP interface rather than the
        // ordinary Ethernet/Wi-Fi adapter, so Smart Auto can select the WAN/IP path.
        let strict_default_route = default_route_next_hop.is_some()
            && default_route_next_hop != Some(0)
            && !point_to_point_default_route;
        let default_route_guid_lc = if strict_default_route {
            default_route_if_index.and_then(Self::get_interface_guid_ascii_lowercase_from_if_index)
        } else {
            None
        };
        let route_owner_bridge_like = default_route_owner
            .as_ref()
            .is_some_and(|(_, _, _, bridge_like)| *bridge_like);

        if let Some(idx) = default_route_if_index {
            log::info!(
                "Will prioritize adapter with interface index {} (has default route)",
                idx
            );
            if point_to_point_default_route {
                log::info!(
                    "Default route appears to be PPP/point-to-point; enabling PPPoE/WAN Smart Auto adapter fallback."
                );
            } else if !strict_default_route {
                log::info!(
                    "Default route is not gateway-strict (next_hop=0.0.0.0); adapter binding will not be strict."
                );
            }
            if let Some(target_ip) = self.default_route_target_ip {
                log::info!(
                    "Route resolution source: {} (target {})",
                    self.default_route_source.as_str(),
                    target_ip
                );
            } else {
                log::info!(
                    "Route resolution source: {}",
                    self.default_route_source.as_str()
                );
            }
            if let Some((friendly_name, description, kind, bridge_like)) = &default_route_owner {
                log::info!(
                    "Default-route owner: '{}' [{} / {}] bridge_like={}",
                    friendly_name,
                    kind,
                    description,
                    bridge_like
                );
            }
        } else {
            log::warn!("Could not determine default route interface - will use name-based scoring");
        }

        let validate_binding = || {
            let adapter_name_hint = default_route_owner
                .as_ref()
                .map(|(friendly_name, _, _, _)| friendly_name.as_str());
            if self.repair_winpkfilter_binding {
                Self::ensure_winpkfilter_binding_for_adapter(
                    default_route_if_index,
                    adapter_name_hint,
                )
            } else {
                Self::check_winpkfilter_binding_for_adapter(
                    default_route_if_index,
                    adapter_name_hint,
                )
            }
        };

        // The driver only reports adapters its filter is attached to. When the
        // default-route adapter is already in that list there is nothing left
        // to ensure, and asking PowerShell to confirm it cost a measured 2.3
        // seconds of a 5.2 second connect to print "already enabled".
        let binding_already_live = default_route_if_index
            .and_then(Self::get_interface_guid_ascii_lowercase_from_if_index)
            .is_some_and(|guid| Self::driver_lists_adapter(&guid));

        let default_route_binding_error = if binding_already_live {
            log::info!(
                "WinpkFilter binding is live on the default-route adapter (reported by the driver); skipping the PowerShell check"
            );
            None
        } else if let Err(err) = validate_binding() {
            log::warn!(
                "WinpkFilter binding check on default-route adapter failed before enumeration: {}",
                err
            );
            Some(err)
        } else {
            None
        };

        // Find adapters
        let driver = ndisapi::Ndisapi::new("NDISRD")
            .map_err(|e| VpnError::SplitTunnel(format!("Failed to open driver: {}", e)))?;

        let adapters = driver
            .get_tcpip_bound_adapters_info()
            .map_err(|e| VpnError::SplitTunnel(format!("Failed to enumerate adapters: {}", e)))?;

        log::info!("Found {} adapters", adapters.len());

        let mut vpn_adapter: Option<(usize, String)> = None;
        let mut physical_candidates: Vec<PhysicalCandidate> = Vec::new();
        let mut unknown_physical_candidates: Vec<PhysicalCandidate> = Vec::new();
        // Set when a recognised third-party VPN owns the default route. Recorded
        // here rather than read back off `physical_candidates` because a manual
        // binding preference makes virtual adapters skip the candidate list
        // entirely, and that is exactly the case where naming the culprit matters.
        let mut route_owner_vpn_product: Option<&'static str> = None;

        for (idx, adapter) in adapters.iter().enumerate() {
            let internal_name = adapter.get_name();
            // Prefer the operational interface alias from GetAdaptersAddresses
            // (e.g. "Ethernet 2") over the legacy adapter description from
            // GetAdaptersInfo (e.g. "Realtek PCIe GbE Family Controller #2").
            // PowerShell's Get-NetAdapterBinding -Name expects the alias.
            let friendly_name = choose_adapter_operational_name(
                get_adapter_friendly_name_v2(internal_name),
                get_adapter_friendly_name(internal_name),
                // ndisapi has extra NDISWAN-aware lookup logic as a final fallback.
                ndisapi::Ndisapi::get_friendly_adapter_name(internal_name).ok(),
            );

            log::info!(
                "  Adapter {}: '{}' (internal: {})",
                idx,
                friendly_name,
                internal_name
            );

            let name_lower = internal_name.to_lowercase();
            let friendly_lower = friendly_name.to_lowercase();

            // Check if this is our VPN adapter (SwiftTunnel/Wintun)
            // Priority order:
            // 1. LUID matching (most reliable - directly identifies our Wintun adapter)
            // 2. Name matching (friendly name or internal name contains keywords)
            //
            // CRITICAL FIX (v0.9.15): LUID matching resolves adapter detection failures
            // that occurred after v0.9.11 for some users. The issue was that:
            // - GetAdaptersInfo sometimes fails to find newly created Wintun adapters
            // - This caused friendly_name to be empty
            // - Name-based matching failed because internal_name is just a GUID
            // - The LUID is always available and uniquely identifies our adapter
            let is_vpn_by_luid = vpn_adapter_luid != 0
                && check_adapter_matches_luid(internal_name, vpn_adapter_luid);
            let is_vpn_by_name = name_lower.contains(&vpn_adapter_name.to_lowercase())
                || name_lower.contains("swifttunnel")
                || name_lower.contains("wintun")
                || friendly_lower.contains(&vpn_adapter_name.to_lowercase())
                || friendly_lower.contains("swifttunnel")
                || friendly_lower.contains("wintun");
            let is_vpn = is_vpn_by_luid || is_vpn_by_name;

            if is_vpn_by_luid && !is_vpn_by_name {
                log::info!("    -> VPN adapter identified by LUID (friendly name unavailable)");
            }

            // Filter out virtual adapters (VPNs, tunnels, etc.)
            // These should NOT be selected as the physical adapter
            // IMPORTANT: Do NOT filter based on empty friendly_name - that would skip
            // adapters where the name lookup failed (including potentially our VPN adapter)
            let is_virtual = name_lower.contains("loopback")
                || friendly_lower.contains("loopback")
                || friendly_lower.contains("isatap")
                || friendly_lower.contains("teredo")
                // Third-party VPN adapters, matched by product name. See
                // `third_party_vpn_product` for why IfType cannot do this.
                || Self::third_party_vpn_product(&friendly_name).is_some()
                // Generic virtual adapter detection (but NOT if friendly name is empty -
                // that could be our VPN adapter where name lookup failed)
                || (!friendly_lower.is_empty() && (
                    friendly_lower.contains("virtual")
                    || friendly_lower.contains("vpn")
                    || friendly_lower.contains("tunnel")
                ));

            // Smart Auto may bind to an active third-party
            // VPN/virtual adapter, but only when it currently owns the default route.
            // This keeps behavior simple and deterministic without adding new UX modes.
            let internal_guid_lc = Self::extract_guid_ascii_lowercase(internal_name);
            let matches_preferred_guid =
                self.binding_preference.as_ref().is_some_and(|preferred| {
                    internal_guid_lc.as_deref() == Some(preferred.guid.as_str())
                });
            let guid_matches_default = strict_default_route
                && default_route_guid_lc
                    .as_ref()
                    .is_some_and(|guid| internal_guid_lc.as_deref() == Some(guid.as_str()));

            let mut adapter_if_index =
                Self::resolve_adapter_interface_index(internal_name, &friendly_name);
            if guid_matches_default {
                // If we can match by GUID, prefer the default-route IfIndex. This makes
                // default-route binding robust even when alias/description lookups fail.
                adapter_if_index = default_route_if_index;
            }

            let is_up = adapter_if_index.and_then(Self::is_interface_oper_up);
            let (resolved_description, resolved_kind) = adapter_if_index
                .and_then(Self::get_adapter_details_for_if_index)
                .map(|(_, description, kind)| (description, kind))
                .unwrap_or_else(|| {
                    (
                        friendly_name.clone(),
                        if is_virtual {
                            "tunnel".to_string()
                        } else {
                            "other".to_string()
                        },
                    )
                });

            // The brand check above only saw the friendly name, and it only fed the
            // *fallback* kind -- when `get_adapter_details_for_if_index` succeeded,
            // the IfType-derived kind won unconditionally. That is how a NordLynx
            // adapter reached the picker labelled "other": the lookup succeeded, and
            // a userspace WireGuard miniport reports no tunnel IfType.
            //
            // Re-check now that the device description is known, and let a brand
            // match override the IfType kind. Everything downstream keys off
            // `kind == "tunnel"` (bridge-sibling filtering, the recommendation, and
            // `manual_adapter_unusable_reason` in the desktop crate), so this is the
            // single place that has to be right.
            let vpn_product = Self::third_party_vpn_product(&friendly_name)
                .or_else(|| Self::third_party_vpn_product(&resolved_description));
            let is_virtual = is_virtual || vpn_product.is_some();
            let resolved_kind = if vpn_product.is_some() && resolved_kind != "loopback" {
                "tunnel".to_string()
            } else {
                resolved_kind
            };
            if let Some(product) = vpn_product {
                log::info!("    -> Third-party VPN adapter detected ({product})");
                if adapter_if_index.is_some() && adapter_if_index == default_route_if_index {
                    log::warn!("    -> {product} currently owns the default route");
                    route_owner_vpn_product = Some(product);
                }
            }

            let has_default_route = strict_default_route
                && adapter_if_index.is_some()
                && default_route_if_index.is_some()
                && adapter_if_index == default_route_if_index;
            let virtual_default_route_candidate =
                Self::should_allow_virtual_default_route_candidate(
                    is_virtual,
                    adapter_if_index,
                    default_route_if_index,
                    self.binding_preference.is_some(),
                );
            let has_default_route_for_scoring =
                has_default_route || virtual_default_route_candidate;

            if is_vpn {
                log::info!("    -> VPN adapter (SwiftTunnel/Wintun)");
                vpn_adapter = Some((idx, friendly_name.clone()));
            } else if is_virtual && !virtual_default_route_candidate {
                log::info!("    -> Skipped (virtual/VPN adapter)");
            } else {
                if let Some(score) = Self::score_physical_candidate(
                    &friendly_name,
                    idx,
                    has_default_route_for_scoring,
                ) {
                    if virtual_default_route_candidate {
                        log::info!(
                            "    -> Virtual/VPN adapter allowed (Smart Auto + active default route)"
                        );
                    }
                    if has_default_route_for_scoring {
                        log::info!("    -> Has DEFAULT ROUTE (priority +1000)");
                    }
                    log::info!(
                        "    -> Physical adapter candidate (score: {}, has_default_route: {})",
                        score,
                        has_default_route_for_scoring
                    );
                    physical_candidates.push(PhysicalCandidate {
                        idx,
                        guid: internal_guid_lc.unwrap_or_default(),
                        friendly_name: friendly_name.clone(),
                        description: resolved_description.clone(),
                        kind: resolved_kind.clone(),
                        internal_name: internal_name.to_string(),
                        if_index: adapter_if_index,
                        score,
                        is_up,
                    });
                } else if matches_preferred_guid {
                    log::info!(
                        "    -> Included due to preferred GUID match (friendly name unavailable)"
                    );
                    physical_candidates.push(PhysicalCandidate {
                        idx,
                        guid: internal_guid_lc.unwrap_or_default(),
                        friendly_name: friendly_name.clone(),
                        description: resolved_description.clone(),
                        kind: resolved_kind.clone(),
                        internal_name: internal_name.to_string(),
                        if_index: adapter_if_index,
                        score: 0,
                        is_up,
                    });
                } else if internal_guid_lc.is_some() && has_default_route_for_scoring {
                    log::info!(
                        "    -> Deferred as default-route unknown NDIS candidate (friendly name unavailable)"
                    );
                    unknown_physical_candidates.push(PhysicalCandidate {
                        idx,
                        guid: internal_guid_lc.unwrap_or_default(),
                        friendly_name: friendly_name.clone(),
                        description: resolved_description.clone(),
                        kind: resolved_kind.clone(),
                        internal_name: internal_name.to_string(),
                        if_index: adapter_if_index,
                        score: -500 + (10 - idx.min(10)) as i32,
                        is_up,
                    });
                } else if internal_guid_lc.is_some() {
                    log::info!("    -> Skipped unknown NDIS candidate without default-route proof");
                } else {
                    log::info!("    -> Skipped (unknown adapter, no friendly name)");
                }
            }
        }

        if physical_candidates.is_empty() && !unknown_physical_candidates.is_empty() {
            log::warn!(
                "No named WinpkFilter adapter candidates were available; falling back to {} unknown NDIS candidate(s)",
                unknown_physical_candidates.len()
            );
            physical_candidates = unknown_physical_candidates;
        }

        let binding_preference = self.binding_preference.clone();
        let (mut selected, used_wan_only_fallback, used_preferred_physical_adapter) =
            Self::select_best_physical_candidate_with_preference(
                &physical_candidates,
                default_route_if_index,
                strict_default_route,
                binding_preference.as_ref(),
            );

        let mut manual_preference_missing_auto_fallback = false;
        if let Some(preference) = binding_preference.as_ref() {
            if used_preferred_physical_adapter {
                if let Some(selected) = selected {
                    log::info!(
                        "Selected physical adapter via user preference GUID {}: '{}' (internal: '{}')",
                        preference.guid,
                        selected.friendly_name,
                        selected.internal_name
                    );
                }
            } else {
                match preference.source {
                    BindingPreferenceSource::Manual => {
                        log::warn!(
                            "Manual adapter GUID {} was not found in NDIS candidates; falling back to Smart Auto selection.",
                            preference.guid
                        );
                        manual_preference_missing_auto_fallback = true;
                    }
                    BindingPreferenceSource::RememberedAuto => {
                        log::warn!(
                            "Remembered adapter GUID {} was not found in NDIS candidates; falling back to auto selection.",
                            preference.guid
                        );
                    }
                }
            }
        }

        let mut used_point_to_point_wan_fallback = false;
        if selected.is_some()
            && !used_preferred_physical_adapter
            && point_to_point_default_route
            && !selected.is_some_and(Self::is_point_to_point_candidate)
            && let Some(wan_candidate) =
                Self::select_point_to_point_wan_candidate(&physical_candidates)
        {
            log::info!(
                "PPPoE/WAN Smart Auto: replacing '{}' with '{}' for point-to-point default route",
                selected
                    .map(|candidate| candidate.friendly_name.as_str())
                    .unwrap_or("unknown"),
                wan_candidate.friendly_name
            );
            selected = Some(wan_candidate);
            used_point_to_point_wan_fallback = true;
        }

        let default_route_binding_missing =
            default_route_binding_error.as_ref().is_some_and(|err| {
                let details = err.to_string();
                Self::is_winpkfilter_binding_missing_failure(&details)
                    || Self::is_winpkfilter_binding_disabled_failure(&details)
            });

        let used_bridge_sibling = if selected.is_none()
            && strict_default_route
            && Self::should_try_bridge_sibling_after_binding_check(
                route_owner_bridge_like,
                default_route_binding_error.as_ref(),
            ) {
            selected = Self::select_bridge_sibling_candidate(&physical_candidates);
            selected.is_some()
        } else {
            false
        };
        let used_route_owner_fallback = if selected.is_none()
            && strict_default_route
            && Self::should_try_route_owner_fallback_after_binding_check(
                default_route_binding_error.as_ref(),
            ) {
            selected = Self::select_route_owner_named_candidate(
                &physical_candidates,
                default_route_owner.as_ref(),
            );
            selected.is_some()
        } else {
            false
        };
        let used_single_candidate_fallback = if selected.is_none() && default_route_binding_missing
        {
            selected = Self::select_single_viable_candidate(&physical_candidates);
            selected.is_some()
        } else {
            false
        };

        self.manual_binding_active = used_preferred_physical_adapter
            && binding_preference
                .as_ref()
                .is_some_and(|preference| preference.source == BindingPreferenceSource::Manual);
        self.cached_override_used = used_preferred_physical_adapter
            && binding_preference.as_ref().is_some_and(|preference| {
                preference.source == BindingPreferenceSource::RememberedAuto
            });

        let decision_stage = if self.manual_binding_active {
            BindingStage::ManualPreference
        } else if self.cached_override_used {
            BindingStage::RememberedOverride
        } else if used_bridge_sibling {
            BindingStage::BridgeSibling
        } else if used_route_owner_fallback {
            BindingStage::RouteOwnerFallback
        } else if used_single_candidate_fallback {
            BindingStage::SingleCandidateFallback
        } else if used_wan_only_fallback || used_point_to_point_wan_fallback {
            BindingStage::WanFallback
        } else if selected.is_some() {
            BindingStage::ExactRouteMatch
        } else {
            BindingStage::Unrecoverable
        };

        if selected.is_none() && physical_candidates.is_empty() {
            self.binding_candidates.clear();
            self.recommended_adapter_guid = None;

            let suffix = default_route_if_index
                .map(|def| format!(" for default-route interface index {def}"))
                .unwrap_or_default();
            if default_route_binding_missing {
                let adapter_label = default_route_owner
                    .as_ref()
                    .map(|(friendly_name, _, _, _)| friendly_name.as_str())
                    .unwrap_or("active network adapter");
                let binding_disabled = default_route_binding_error.as_ref().is_some_and(|err| {
                    Self::is_winpkfilter_binding_disabled_failure(&err.to_string())
                });
                return Err(self.record_unavailable_route_binding(adapter_label, binding_disabled));
            }
            self.binding_stage = BindingStage::Unrecoverable.as_str().to_string();
            self.binding_reason = "SwiftTunnel could not see any WinpkFilter-bound network adapters. SwiftTunnel will repair the binding automatically, then try again.".to_string();
            self.last_validation_result = "no_winpkfilter_bound_adapters".to_string();
            return Err(VpnError::SplitTunnel(format!(
                "No WinpkFilter-bound NDIS adapters were visible{suffix}."
            )));
        }

        if strict_default_route
            && default_route_if_index.is_some()
            && selected.is_none()
            && default_route_binding_missing
        {
            let adapter_label = default_route_owner
                .as_ref()
                .map(|(friendly_name, _, _, _)| friendly_name.as_str())
                .unwrap_or("active network adapter");
            let binding_disabled = default_route_binding_error
                .as_ref()
                .is_some_and(|err| Self::is_winpkfilter_binding_disabled_failure(&err.to_string()));
            self.binding_candidates = physical_candidates
                .iter()
                .map(|candidate| {
                    Self::to_binding_candidate_info(
                        candidate,
                        default_route_if_index,
                        BindingStage::SmartAuto,
                        "Candidate available after WinpkFilter binding repair",
                    )
                })
                .collect();
            self.recommended_adapter_guid = None;
            return Err(self.record_unavailable_route_binding(adapter_label, binding_disabled));
        }

        if strict_default_route
            && selected.is_none()
            && let Some(def) = default_route_if_index
        {
            let mut lines = Vec::new();
            for c in &physical_candidates {
                lines.push(format!(
                    "'{}' if_index={:?} up={:?} score={}",
                    c.friendly_name, c.if_index, c.is_up, c.score
                ));
            }

            self.binding_stage = if route_owner_bridge_like {
                BindingStage::BridgeSibling.as_str().to_string()
            } else {
                BindingStage::Unrecoverable.as_str().to_string()
            };
            self.binding_reason = if let Some(product) = route_owner_vpn_product {
                // Naming the product is the whole fix for this case. The generic
                // "could not prove which adapter owns the active route" told a user
                // with NordVPN running nothing they could act on, so they reset the
                // IP stack and Winsock catalog instead of just quitting NordVPN.
                format!(
                    "{product} is running and currently owns your internet connection, so SwiftTunnel cannot bind to your real network adapter. Quit {product} completely (disconnecting is not always enough), then connect SwiftTunnel."
                )
            } else if route_owner_bridge_like {
                "SwiftTunnel found multiple possible underlay adapters behind a bridge or hypervisor. User confirmation is required.".to_string()
            } else {
                format!(
                    "SwiftTunnel could not prove which adapter owns the active route (default-route ifIndex {}).",
                    def
                )
            };
            self.last_validation_result = "ambiguous_requires_user_choice".to_string();
            self.binding_candidates = physical_candidates
                .iter()
                .map(|candidate| {
                    let candidate_stage = if candidate.if_index == default_route_if_index {
                        BindingStage::ExactRouteMatch
                    } else if route_owner_bridge_like {
                        BindingStage::BridgeSibling
                    } else if Self::is_wan_like_friendly_name(&candidate.friendly_name) {
                        BindingStage::WanFallback
                    } else {
                        BindingStage::SmartAuto
                    };
                    Self::to_binding_candidate_info(
                        candidate,
                        default_route_if_index,
                        candidate_stage,
                        "Candidate available for Smart Auto binding",
                    )
                })
                .collect();
            // Never recommend an adapter that manual selection would then refuse.
            // A VPN tunnel that owns the default route scores +1000 for that alone,
            // which is how the picker came to mark NordLynx as RECOMMENDED while
            // `manual_adapter_unusable_reason` rejected it as a tunnel.
            self.recommended_adapter_guid = self
                .binding_candidates
                .iter()
                .filter(|candidate| {
                    candidate.is_up && candidate.kind != "tunnel" && candidate.kind != "loopback"
                })
                .max_by_key(|candidate| candidate.score)
                .map(|candidate| candidate.guid.clone());

            let binding_error = default_route_binding_error
                .as_ref()
                .map(|error| format!(" Default-route binding check failed first: {error}."))
                .unwrap_or_default();
            if let Some(product) = route_owner_vpn_product {
                return Err(VpnError::SplitTunnel(format!(
                    "{product} is running and owns your internet connection. Quit {product} completely, then connect SwiftTunnel. \
                     (Default-route ifIndex {def} belongs to a {product} tunnel adapter.{binding_error})"
                )));
            }

            return Err(VpnError::SplitTunnel(format!(
                "No NDIS adapter matched the default-route interface index {def}.{binding_error} Candidates: {}",
                lines.join(", ")
            )));
        }

        if let Some(selected) = selected {
            self.binding_stage = decision_stage.as_str().to_string();
            self.binding_reason = match decision_stage {
                BindingStage::ManualPreference => {
                    "Connected using the adapter selected in Manual mode.".to_string()
                }
                BindingStage::RememberedOverride => {
                    "Connected using the remembered Smart Auto adapter for this network."
                        .to_string()
                }
                BindingStage::BridgeSibling => {
                    "Connected using the only viable underlay adapter behind the active bridge or hypervisor route owner.".to_string()
                }
                BindingStage::RouteOwnerFallback => {
                    "Connected using the adapter whose name matches the Windows default-route owner when the interface index did not map back into NDIS.".to_string()
                }
                BindingStage::SingleCandidateFallback => {
                    "Connected using the only viable WinpkFilter adapter because the Windows default-route interface index did not map back into NDIS.".to_string()
                }
                BindingStage::WanFallback => {
                    "Connected using WAN fallback because the active route resolves through WAN pseudo-adapters.".to_string()
                }
                _ => "Connected using the active default-route adapter.".to_string(),
            };
            if manual_preference_missing_auto_fallback {
                self.binding_reason = format!(
                    "Selected manual adapter was unavailable, so SwiftTunnel used Smart Auto: {}",
                    self.binding_reason
                );
            }
            self.last_validation_result = format!("selected_{}", decision_stage.as_str());
            if manual_preference_missing_auto_fallback {
                self.last_validation_result = format!(
                    "manual_preference_missing_auto_fallback_{}",
                    decision_stage.as_str()
                );
            }
            self.recommended_adapter_guid = Some(selected.guid.clone());
            let selected_binding_reason = self.binding_reason.clone();
            self.binding_candidates = physical_candidates
                .iter()
                .map(|candidate| {
                    let candidate_stage = if candidate.guid == selected.guid {
                        decision_stage
                    } else if candidate.if_index == default_route_if_index {
                        BindingStage::ExactRouteMatch
                    } else if Self::is_wan_like_friendly_name(&candidate.friendly_name) {
                        BindingStage::WanFallback
                    } else if route_owner_bridge_like {
                        BindingStage::BridgeSibling
                    } else if used_single_candidate_fallback {
                        BindingStage::SingleCandidateFallback
                    } else {
                        BindingStage::SmartAuto
                    };
                    let candidate_reason = if candidate.guid == selected.guid {
                        selected_binding_reason.as_str()
                    } else {
                        "Candidate available for Smart Auto binding"
                    };
                    Self::to_binding_candidate_info(
                        candidate,
                        default_route_if_index,
                        candidate_stage,
                        candidate_reason,
                    )
                })
                .collect();
            if used_wan_only_fallback {
                log::warn!(
                    "No strict default-route IfIndex match was found. Falling back to WAN-only candidate selection."
                );
            }
            let idx = selected.idx;
            let friendly_name = &selected.friendly_name;
            let internal_name = &selected.internal_name;
            let if_index = selected.if_index;
            let score = selected.score;

            // Warn if selected adapter doesn't have default route but others exist
            let has_default = strict_default_route
                && if_index.is_some()
                && default_route_if_index.is_some()
                && if_index == default_route_if_index;
            if strict_default_route && !has_default && default_route_if_index.is_some() {
                if used_preferred_physical_adapter {
                    log::info!(
                        "Selected adapter '{}' via user preference (default-route IfIndex {:?}).",
                        friendly_name,
                        default_route_if_index
                    );
                } else if used_wan_only_fallback {
                    log::warn!(
                        "Selected adapter '{}' via WAN-only fallback (default-route IfIndex {:?} not directly visible in NDIS).",
                        friendly_name,
                        default_route_if_index
                    );
                } else if used_single_candidate_fallback {
                    log::warn!(
                        "Selected adapter '{}' as the only viable WinpkFilter candidate (default-route IfIndex {:?} not directly visible in NDIS).",
                        friendly_name,
                        default_route_if_index
                    );
                } else {
                    log::warn!(
                        "Selected adapter '{}' does NOT have the default route - traffic may not be intercepted!",
                        friendly_name
                    );
                    log::warn!(
                        "This could cause split tunnel to fail. Check if the correct network adapter is being used."
                    );
                }
            }

            self.physical_adapter_idx = Some(idx);
            self.physical_adapter_name = Some(internal_name.clone());
            self.physical_adapter_friendly_name = Some(friendly_name.clone());
            self.physical_adapter_kind = Some(selected.kind.clone());
            self.physical_adapter_if_index = if_index;
            self.selected_adapter_seen_by_ndisrd = true;
            log::info!(
                "Selected physical adapter: {} (index {}, internal: '{}', if_index: {:?}, score: {})",
                friendly_name,
                idx,
                internal_name,
                if_index,
                score
            );
        } else {
            self.binding_stage = BindingStage::Unrecoverable.as_str().to_string();
            self.binding_reason =
                "No compatible split-tunnel adapter candidates were found.".to_string();
            self.last_validation_result = "no_physical_adapter_found".to_string();
            return Err(VpnError::SplitTunnel(
                "No physical adapter found".to_string(),
            ));
        }

        // Set VPN adapter (not required for V3 mode where LUID=0)
        if let Some((idx, name)) = vpn_adapter {
            self.vpn_adapter_idx = Some(idx);
            log::info!("Found VPN adapter: {} (index {})", name, idx);
        } else if vpn_adapter_luid == 0 {
            // V3 mode: No Wintun adapter needed - we use UDP relay instead
            log::info!("V3 mode: No VPN adapter required (LUID=0)");
            self.vpn_adapter_idx = None;
        } else {
            return Err(VpnError::SplitTunnel(format!(
                "VPN adapter '{}' not found. Ensure the Wintun adapter was created successfully.",
                vpn_adapter_name
            )));
        }

        Ok(())
    }

    /// Use the shared collector: drain both pipes while the helper runs and
    /// bound inherited streams as well as the process itself.
    fn run_command_with_timeout_capture(
        program: &str,
        args: &[&str],
        timeout_secs: u64,
    ) -> CommandRunOutput {
        let output = crate::run_hidden_command_with_timeout(
            program,
            args,
            Duration::from_secs(timeout_secs),
        );
        CommandRunOutput {
            success: output.success,
            timed_out: output.timed_out,
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
        }
    }

    /// Run a PowerShell command with a timeout and capture output.
    fn run_powershell_with_timeout_capture(script: &str, timeout_secs: u64) -> CommandRunOutput {
        Self::run_command_with_timeout_capture(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            timeout_secs,
        )
    }

    fn build_winpkfilter_binding_script(
        if_index: Option<u32>,
        adapter_name_hint: Option<&str>,
        repair_binding: bool,
    ) -> VpnResult<String> {
        let adapter_label = adapter_name_hint.unwrap_or("selected adapter");
        let adapter_hint_assignment = match adapter_name_hint {
            Some(name) => format!("$adapterHint = '{}'", name.replace('\'', "''")),
            None => "$adapterHint = $null".to_string(),
        };
        let adapter_if_index_assignment = match if_index {
            Some(if_index) => format!("$adapterIfIndex = {if_index}"),
            None => "$adapterIfIndex = $null".to_string(),
        };
        let repair_binding_assignment = if repair_binding {
            "$repairBinding = $true"
        } else {
            "$repairBinding = $false"
        };

        if if_index.is_none() && adapter_name_hint.is_none() {
            return Err(VpnError::SplitTunnel(
                "Physical adapter not configured for WinpkFilter validation".to_string(),
            ));
        }

        Ok(format!(
            r#"
            $ErrorActionPreference = 'Stop'
            $adapterLabel = '{}'
            {}
            {}
            {}

            function Add-BindingCandidate([System.Collections.Generic.List[object]]$Candidates, [string]$Selector, [string]$Value, [string]$DisplayName) {{
                if ([string]::IsNullOrWhiteSpace($Value)) {{
                    return
                }}

                $normalizedKey = ($Selector + '|' + $Value).ToLowerInvariant()
                foreach ($candidate in $Candidates) {{
                    if ($candidate.Key -eq $normalizedKey) {{
                        return
                    }}
                }}

                $Candidates.Add([PSCustomObject]@{{
                    Selector = $Selector
                    Value = $Value
                    DisplayName = $DisplayName
                    Key = $normalizedKey
                }}) | Out-Null
            }}

            function Get-LegacyAdapterMetadata {{
                if ($null -eq $adapterIfIndex) {{
                    return $null
                }}

                $legacyAdapter = $null
                try {{
                    $legacyAdapter = Get-CimInstance -ClassName Win32_NetworkAdapter -Filter ('InterfaceIndex = ' + $adapterIfIndex) -ErrorAction Stop |
                        Select-Object -First 1
                }} catch {{
                    try {{
                        $legacyAdapter = Get-WmiObject Win32_NetworkAdapter -Filter ('InterfaceIndex = ' + $adapterIfIndex) -ErrorAction Stop |
                            Select-Object -First 1
                    }} catch {{
                        $legacyAdapter = $null
                    }}
                }}

                if (-not $legacyAdapter) {{
                    return $null
                }}

                return [PSCustomObject]@{{
                    Name = [string]$legacyAdapter.NetConnectionID
                    InterfaceDescription = [string]$legacyAdapter.Name
                    IfIndex = $legacyAdapter.InterfaceIndex
                }}
            }}

            function Resolve-WinpkFilterCandidates([bool]$IncludeLegacyMetadata) {{
                $candidates = [System.Collections.Generic.List[object]]::new()

                if (-not $IncludeLegacyMetadata) {{
                    if ($null -ne $adapterIfIndex) {{
                        Add-BindingCandidate $candidates 'InterfaceIndex' ([string]$adapterIfIndex) $adapterLabel
                    }}
                    if (-not [string]::IsNullOrWhiteSpace($adapterHint)) {{
                        Add-BindingCandidate $candidates 'Name' $adapterHint $adapterHint
                        Add-BindingCandidate $candidates 'InterfaceDescription' $adapterHint $adapterHint
                    }}
                    return $candidates
                }}

                $legacyAdapter = Get-LegacyAdapterMetadata
                if ($legacyAdapter) {{
                    $displayName = if (-not [string]::IsNullOrWhiteSpace($legacyAdapter.Name)) {{
                        $legacyAdapter.Name
                    }} elseif (-not [string]::IsNullOrWhiteSpace($legacyAdapter.InterfaceDescription)) {{
                        $legacyAdapter.InterfaceDescription
                    }} else {{
                        $adapterLabel
                    }}

                    Add-BindingCandidate $candidates 'Name' $legacyAdapter.Name $displayName
                    Add-BindingCandidate $candidates 'InterfaceDescription' $legacyAdapter.InterfaceDescription $displayName
                }}

                return $candidates
            }}

            function Get-WinpkFilterBinding([object]$Candidate) {{
                $selector = $Candidate.Selector
                $value = $Candidate.Value
                if ($selector -eq 'InterfaceIndex') {{
                    $adapter = Get-NetAdapter -InterfaceIndex ([int]$value) -ErrorAction Stop |
                        Select-Object -First 1
                    if (-not $adapter) {{
                        throw ('Could not resolve adapter by interface index: ' + $value)
                    }}
                    $selector = 'Name'
                    $value = [string]$adapter.Name
                }}
                if ($selector -ne 'Name' -and $selector -ne 'InterfaceDescription') {{
                    throw ('Unsupported WinpkFilter binding selector: ' + $selector)
                }}
                # Query successfully, then compare literal identities. Name and
                # description parameters can interpret user aliases as patterns.
                $matchingBindings = @(Get-NetAdapterBinding -AllBindings -ErrorAction Stop |
                    Where-Object {{
                        $_.ComponentID -eq 'nt_ndisrd' -and (
                            ($selector -eq 'Name' -and $_.Name -eq $value) -or
                            ($selector -eq 'InterfaceDescription' -and $_.InterfaceDescription -eq $value)
                        )
                    }})
                if ($matchingBindings.Count -gt 1) {{
                    throw ('More than one adapter matches WinpkFilter selector ' + $selector + ': ' + $value)
                }}
                if ($matchingBindings.Count -eq 1) {{ return $matchingBindings[0] }}
                return $null
            }}

            function Start-NDISRDService {{
                $service = Get-Service -Name 'NDISRD' -ErrorAction SilentlyContinue
                if (-not $service) {{
                    throw 'NDISRD service is not installed.'
                }}

                if ($service.Status -ne 'Running') {{
                    Write-Output 'Starting NDISRD service before WinpkFilter binding validation'
                    Start-Service -Name 'NDISRD' -ErrorAction Stop
                    $deadline = (Get-Date).AddSeconds(10)
                    do {{
                        Start-Sleep -Milliseconds 250
                        $service = Get-Service -Name 'NDISRD' -ErrorAction Stop
                    }} while ($service.Status -ne 'Running' -and (Get-Date) -lt $deadline)

                    if ($service.Status -ne 'Running') {{
                        throw 'NDISRD service did not reach Running state.'
                    }}
                }}
            }}

            try {{
                $bindingCandidate = $null
                $binding = $null
                # Legacy WMI metadata is a fallback, not a prerequisite for a
                # successful interface-index or alias lookup.
                foreach ($includeLegacy in @($false, $true)) {{
                    $candidates = Resolve-WinpkFilterCandidates $includeLegacy
                    foreach ($candidate in $candidates) {{
                        $binding = Get-WinpkFilterBinding $candidate
                        if ($binding) {{
                            $bindingCandidate = $candidate
                            break
                        }}
                    }}
                    if ($bindingCandidate) {{ break }}
                }}

                if (-not $bindingCandidate) {{
                    throw ('winpkfilter_binding_missing: nt_ndisrd is not bound to adapter ''' + $adapterLabel + ''' (ifIndex=' + $adapterIfIndex + '). SwiftTunnel will repair the binding automatically, then try again.')
                }}

                $adapterName = if ($binding.Name) {{ [string]$binding.Name }} elseif ($bindingCandidate.DisplayName) {{ [string]$bindingCandidate.DisplayName }} else {{ $adapterLabel }}
                $adapterDescription = if ($binding.InterfaceDescription) {{ [string]$binding.InterfaceDescription }} else {{ '' }}
                Write-Output ('Using adapter ''' + $adapterName + ''' via ' + $bindingCandidate.Selector + ' (ifIndex=' + $adapterIfIndex + ', description=' + $adapterDescription + ') for WinpkFilter validation')

                if ($repairBinding) {{ Start-NDISRDService }}

                if (-not $binding.Enabled) {{
                    if (-not $repairBinding) {{
                        throw ('winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter ''' + $adapterName + ''' (ifIndex=' + $adapterIfIndex + '). SwiftTunnel will enable it automatically, then try again.')
                    }}
                    Write-Output ('Enabling WinpkFilter binding on adapter: ' + $adapterName)
                    Enable-NetAdapterBinding -InputObject $binding -Confirm:$false -ErrorAction Stop | Out-Null
                    Start-Sleep -Seconds 2
                    $binding = Get-WinpkFilterBinding $bindingCandidate

                    if (-not $binding) {{
                        throw ('WinpkFilter binding nt_ndisrd could not be queried after enabling on adapter: ' + $adapterName)
                    }}

                    if (-not $binding.Enabled) {{
                        throw ('WinpkFilter binding nt_ndisrd is still disabled on adapter: ' + $adapterName)
                    }}

                    Write-Output ('WinpkFilter binding enabled on adapter: ' + $adapterName)
                }} else {{
                    Write-Output ('WinpkFilter binding already enabled on adapter: ' + $adapterName)
                }}
            }} catch {{
                $errorText = $_.Exception.Message
                if ([string]::IsNullOrWhiteSpace($errorText)) {{
                    $errorText = ($_ | Out-String).Trim()
                }}
                if ([string]::IsNullOrWhiteSpace($errorText)) {{
                    $errorText = 'PowerShell command failed without an exception message.'
                }}

                if ($errorText -like 'winpkfilter_binding_missing:*' -or $errorText -like 'winpkfilter_binding_disabled:*') {{
                    [Console]::Error.WriteLine($errorText)
                }} else {{
                    [Console]::Error.WriteLine('winpkfilter_binding_validation_failed: adapter ''' + $adapterLabel + ''': ' + $errorText)
                }}
                exit 1
            }}
            "#,
            adapter_label.replace('\'', "''"),
            adapter_hint_assignment,
            adapter_if_index_assignment,
            repair_binding_assignment
        ))
    }

    fn build_ensure_winpkfilter_binding_script(
        if_index: Option<u32>,
        adapter_name_hint: Option<&str>,
    ) -> VpnResult<String> {
        Self::build_winpkfilter_binding_script(if_index, adapter_name_hint, true)
    }

    fn build_check_winpkfilter_binding_script(
        if_index: Option<u32>,
        adapter_name_hint: Option<&str>,
    ) -> VpnResult<String> {
        Self::build_winpkfilter_binding_script(if_index, adapter_name_hint, false)
    }

    fn is_nonfatal_winpkfilter_validation_failure(details: &str) -> bool {
        let details = details.to_ascii_lowercase();

        details.contains("invalid class")
            || details.contains("0x80041010")
            || (details.contains("get-netadapter") && details.contains("not recognized"))
            || (details.contains("get-netadapterbinding") && details.contains("not recognized"))
            || (details.contains("enable-netadapterbinding") && details.contains("not recognized"))
    }

    /// The binding check never answered, as opposed to answering badly.
    ///
    /// The difference decides whether an adapter is usable. Every other failure
    /// here is a statement about the adapter: the filter is missing, or it is
    /// disabled. A timeout is a statement about PowerShell, and says nothing at
    /// all about the adapter, so treating one as a fault condemns hardware that
    /// was never examined.
    ///
    /// That is not theoretical. A machine where every `powershell` invocation
    /// takes longer than 15 seconds, 183 of them in three days, timed out on
    /// its real Wi-Fi adapter, had it ruled out on the strength of the timeout,
    /// and fell through to a Windows virtual adapter that was administratively
    /// down. The tunnel came up on the dead adapter, noticed, tore itself down
    /// and started again until the 90 second connect budget ran out. Ten failed
    /// connects, and nothing wrong with the machine's network at all.
    fn is_binding_check_timeout(details: &str) -> bool {
        details.to_ascii_lowercase().contains("timed out after")
    }

    fn is_winpkfilter_binding_missing_failure(details: &str) -> bool {
        let details = details.to_ascii_lowercase();
        details.contains("winpkfilter_binding_missing")
            || (details.contains("nt_ndisrd")
                && (details.contains("not installed on adapter")
                    || details.contains("not bound to adapter")))
    }

    fn is_winpkfilter_binding_disabled_failure(details: &str) -> bool {
        let details = details.to_ascii_lowercase();
        details.contains("winpkfilter_binding_disabled")
            || (details.contains("nt_ndisrd") && details.contains("disabled on adapter"))
    }

    /// Whether to carry on despite the binding check failing.
    ///
    /// Only when NDISRD has already enumerated the adapter itself, which is a
    /// better source than PowerShell in both of these cases. If the driver has
    /// the adapter in its TCP/IP-bound list and PowerShell says the filter is
    /// missing, the driver is right. If PowerShell never answered, there is
    /// nothing to weigh against the driver at all.
    ///
    /// The timeout case used to be excluded, which had it exactly backwards: a
    /// contradicted check was survivable and a check that failed to run was
    /// fatal.
    fn should_soft_accept_binding_validation_failure(
        details: &str,
        adapter_seen_by_ndisrd: bool,
    ) -> bool {
        adapter_seen_by_ndisrd
            && (Self::is_winpkfilter_binding_missing_failure(details)
                || Self::is_binding_check_timeout(details))
    }

    fn record_unavailable_route_binding(
        &mut self,
        adapter_label: &str,
        binding_disabled: bool,
    ) -> VpnError {
        // Preflight exports the stage and reason, not last_validation_result.
        // A disabled binding is expected while disconnected. Calling it missing
        // makes startup enable it again and announce a repair on every launch.
        self.binding_stage = if binding_disabled {
            BindingStage::WinpkFilterBindingDisabled
        } else {
            BindingStage::WinpkFilterBindingMissing
        }
        .as_str()
        .to_string();
        self.binding_reason = if binding_disabled {
            "SwiftTunnel found the active network adapter, but the WinpkFilter binding is disabled while disconnected. Connect will enable it automatically.".to_string()
        } else {
            "SwiftTunnel found the active network adapter, but the WinpkFilter binding is missing. SwiftTunnel will repair it automatically, then try again.".to_string()
        };
        self.last_validation_result = self.binding_stage.clone();
        VpnError::SplitTunnel(if binding_disabled {
            Self::winpkfilter_binding_disabled_message(adapter_label)
        } else {
            Self::winpkfilter_binding_missing_message(adapter_label)
        })
    }

    /// Whether the driver itself reports this adapter.
    ///
    /// It can only report an adapter the filter is attached to and enabled on,
    /// so this answers the binding question in milliseconds without starting
    /// PowerShell. Any failure answers "not known" and the caller falls back to
    /// the full check, which can also repair the binding.
    fn driver_lists_adapter(guid_lc: &str) -> bool {
        let Ok(driver) = ndisapi::Ndisapi::new("NDISRD") else {
            return false;
        };
        let Ok(adapters) = driver.get_tcpip_bound_adapters_info() else {
            return false;
        };
        Self::adapter_names_include_guid(adapters.iter().map(|adapter| adapter.get_name()), guid_lc)
    }

    fn adapter_names_include_guid<'a>(
        mut names: impl Iterator<Item = &'a str>,
        guid_lc: &str,
    ) -> bool {
        !guid_lc.is_empty()
            && names
                .any(|name| Self::extract_guid_ascii_lowercase(name).as_deref() == Some(guid_lc))
    }

    fn winpkfilter_binding_missing_message(adapter_label: &str) -> String {
        format!(
            "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter '{}'. SwiftTunnel will repair the binding automatically, then try again.",
            adapter_label
        )
    }

    fn winpkfilter_binding_disabled_message(adapter_label: &str) -> String {
        format!(
            "winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter '{}'. SwiftTunnel will enable it when connecting.",
            adapter_label
        )
    }

    /// Ensure the WinpkFilter lightweight filter is enabled on a target adapter.
    ///
    /// Without the `nt_ndisrd` binding on the active adapter, split tunneling can
    /// appear connected while capturing zero packets because NDISRD never attaches
    /// to the adapter carrying the real traffic.
    /// Maximum attempts for WinpkFilter binding enablement.
    const BINDING_MAX_ATTEMPTS: u32 = 3;
    /// Per-attempt timeout for the PowerShell binding script (seconds).
    const BINDING_TIMEOUT_SECS: u64 = 15;
    /// Delay between binding retry attempts.
    const BINDING_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

    fn ensure_winpkfilter_binding_for_adapter(
        if_index: Option<u32>,
        adapter_name_hint: Option<&str>,
    ) -> VpnResult<()> {
        let adapter_label = adapter_name_hint.unwrap_or("selected adapter");

        log::info!("Ensuring WinpkFilter binding on adapter: {}", adapter_label);

        let script = Self::build_ensure_winpkfilter_binding_script(if_index, adapter_name_hint)?;
        let mut last_details = String::new();

        for attempt in 1..=Self::BINDING_MAX_ATTEMPTS {
            if attempt > 1 {
                log::info!(
                    "Retrying WinpkFilter binding on '{}' (attempt {}/{}), waiting {}ms...",
                    adapter_label,
                    attempt,
                    Self::BINDING_MAX_ATTEMPTS,
                    Self::BINDING_RETRY_DELAY.as_millis()
                );
                std::thread::sleep(Self::BINDING_RETRY_DELAY);
            }

            let output =
                Self::run_powershell_with_timeout_capture(&script, Self::BINDING_TIMEOUT_SECS);
            if output.success {
                let details = output.stdout.trim();
                if details.is_empty() {
                    log::info!(
                        "WinpkFilter binding verified on adapter '{}'",
                        adapter_label
                    );
                } else {
                    log::info!("{}", details);
                }
                return Ok(());
            }

            log::warn!(
                "WinpkFilter binding validation failed for '{}' (attempt {}/{}, exit={:?}, timed_out={}): stdout='{}' stderr='{}'",
                adapter_label,
                attempt,
                Self::BINDING_MAX_ATTEMPTS,
                output.exit_code,
                output.timed_out,
                output.stdout.trim(),
                output.stderr.trim()
            );

            last_details = output.summarize_failure(Self::BINDING_TIMEOUT_SECS, "PowerShell");

            // Nonfatal failures (missing CIM support) should not be retried.
            if Self::is_nonfatal_winpkfilter_validation_failure(&last_details) {
                log::warn!(
                    "Skipping WinpkFilter binding validation on adapter '{}' because Windows NetAdapter CIM support is unavailable: {}",
                    adapter_label,
                    last_details
                );
                return Ok(());
            }

            // A timeout is not retried. Every attempt costs the full 15s, and
            // the outcome no longer depends on which attempt produced it: a
            // timeout now means "unknown", and callers proceed on unknown. A
            // machine slow enough to miss the deadline once misses it three
            // times, so retrying only spends 45 seconds of a 90 second connect
            // budget to reach the same answer. That is what exhausted the
            // budget on the machine this was found on, twice per attempt,
            // before anything had been connected.
            if Self::is_binding_check_timeout(&last_details) {
                log::warn!(
                    "WinpkFilter binding check on '{}' timed out; treating the binding as unknown rather than faulty and continuing",
                    adapter_label
                );
                break;
            }

            // Only retry transient failures, not permanent binding faults. The
            // driver repair path can re-install the LWF component and rebind it
            // to the adapter.
            if Self::is_winpkfilter_binding_missing_failure(&last_details) {
                last_details = Self::winpkfilter_binding_missing_message(adapter_label);
                break;
            }
        }

        if Self::is_winpkfilter_binding_missing_failure(&last_details) {
            return Err(VpnError::SplitTunnel(last_details));
        }

        Err(VpnError::SplitTunnel(format!(
            "Failed to ensure WinpkFilter binding on adapter '{}': {}",
            adapter_label, last_details
        )))
    }

    fn check_winpkfilter_binding_for_adapter(
        if_index: Option<u32>,
        adapter_name_hint: Option<&str>,
    ) -> VpnResult<()> {
        let adapter_label = adapter_name_hint.unwrap_or("selected adapter");

        log::info!(
            "Checking WinpkFilter binding on adapter without enabling it: {}",
            adapter_label
        );

        let script = Self::build_check_winpkfilter_binding_script(if_index, adapter_name_hint)?;
        let output = Self::run_powershell_with_timeout_capture(&script, Self::BINDING_TIMEOUT_SECS);
        if output.success {
            let details = output.stdout.trim();
            if details.is_empty() {
                log::info!(
                    "WinpkFilter binding already enabled on adapter '{}'",
                    adapter_label
                );
            } else {
                log::info!("{}", details);
            }
            return Ok(());
        }

        let details = output.summarize_failure(Self::BINDING_TIMEOUT_SECS, "PowerShell");

        if Self::is_nonfatal_winpkfilter_validation_failure(&details) {
            log::warn!(
                "Skipping read-only WinpkFilter binding validation on adapter '{}' because Windows NetAdapter CIM support is unavailable: {}",
                adapter_label,
                details
            );
            return Ok(());
        }

        if Self::is_winpkfilter_binding_disabled_failure(&details) {
            return Err(VpnError::SplitTunnel(
                Self::winpkfilter_binding_disabled_message(adapter_label),
            ));
        }

        if Self::is_winpkfilter_binding_missing_failure(&details) {
            return Err(VpnError::SplitTunnel(
                Self::winpkfilter_binding_missing_message(adapter_label),
            ));
        }

        Err(VpnError::SplitTunnel(format!(
            "Failed to check WinpkFilter binding on adapter '{}': {}",
            adapter_label, details
        )))
    }

    fn ensure_winpkfilter_binding(&self) -> VpnResult<()> {
        // The driver enumerated this adapter during selection, and it only
        // lists adapters its filter is attached to and enabled on. Running
        // PowerShell again cost about a second of every connect to confirm
        // that. Its "missing" and timeout answers were already ignored below
        // for a listed adapter, so the run could only ever agree.
        if self.selected_adapter_seen_by_ndisrd {
            log::info!(
                "WinpkFilter binding confirmed by the driver's adapter list; skipping the PowerShell check"
            );
            return Ok(());
        }
        match Self::ensure_winpkfilter_binding_for_adapter(
            self.physical_adapter_if_index,
            self.physical_adapter_friendly_name
                .as_deref()
                .or(self.physical_adapter_name.as_deref()),
        ) {
            Ok(()) => Ok(()),
            Err(err) => {
                let details = err.to_string();
                if Self::should_soft_accept_binding_validation_failure(
                    &details,
                    self.selected_adapter_seen_by_ndisrd,
                ) {
                    log::warn!(
                        "PowerShell reported WinpkFilter missing on the selected adapter, but NDISRD already enumerated it as TCP/IP-bound; continuing with the driver-selected adapter. Details: {}",
                        details
                    );
                    return Ok(());
                }
                Err(err)
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn install_winpkfilter_ipv6_block_for_adapter(physical_name: &str) -> Result<(), String> {
        const MAX_ATTEMPTS: u32 = 5;
        const RETRY_DELAY: Duration = Duration::from_millis(200);

        let driver = ndisapi::Ndisapi::new("NDISRD")
            .map_err(|e| format!("Failed to open WinpkFilter driver: {e}"))?;
        for attempt in 1..=MAX_ATTEMPTS {
            let adapters = driver
                .get_tcpip_bound_adapters_info()
                .map_err(|e| format!("Failed to enumerate WinpkFilter adapters: {e}"))?;
            if let Some(adapter) = adapters
                .iter()
                .find(|adapter| adapter.get_name() == physical_name)
            {
                let adapter_handle = adapter.get_handle().0 as usize as u64;
                return super::ipv6_recovery::install_winpkfilter_ipv6_block_filters(
                    &driver,
                    adapter_handle,
                )
                .map_err(|e| format!("Failed to install WinpkFilter IPv6 block filters: {e}"));
            }

            if attempt < MAX_ATTEMPTS {
                std::thread::sleep(RETRY_DELAY);
            }
        }

        Err(format!(
            "WinpkFilter adapter '{physical_name}' was not found during IPv6 setup"
        ))
    }

    #[cfg(not(target_os = "windows"))]
    fn install_winpkfilter_ipv6_block_for_adapter(_physical_name: &str) -> Result<(), String> {
        Err("WinpkFilter IPv6 block filters are only available on Windows.".to_string())
    }

    #[cfg(test)]
    fn disable_ipv6_with_filter_installer<F>(&mut self, installer: F) -> VpnResult<()>
    where
        F: Fn(&str) -> Result<(), String>,
    {
        self.disable_ipv6_with_filter_installer_and_probe(installer, has_ipv6_binding_native)
    }

    #[cfg(test)]
    fn disable_ipv6_with_filter_installer_and_probe<F, P>(
        &mut self,
        installer: F,
        ipv6_probe: P,
    ) -> VpnResult<()>
    where
        F: Fn(&str) -> Result<(), String>,
        P: Fn(u32) -> Option<bool>,
    {
        self.disable_ipv6_with_filter_dependencies(
            installer,
            ipv6_probe,
            remove_winpkfilter_ipv6_block_filters,
        )
    }

    #[cfg(test)]
    fn disable_ipv6_with_filter_dependencies<F, P, C>(
        &mut self,
        installer: F,
        ipv6_probe: P,
        cleanup: C,
    ) -> VpnResult<()>
    where
        F: Fn(&str) -> Result<(), String>,
        P: Fn(u32) -> Option<bool>,
        C: FnOnce() -> Result<(), String>,
    {
        // These fixtures inject filter operations and never change the host's
        // route policy. Production injects the native steering function below.
        self.disable_ipv6_with_full_dependencies(installer, ipv6_probe, cleanup, |_| {})
    }

    fn disable_ipv6_with_full_dependencies<F, P, C, S>(
        &mut self,
        installer: F,
        ipv6_probe: P,
        cleanup: C,
        steer: S,
    ) -> VpnResult<()>
    where
        F: Fn(&str) -> Result<(), String>,
        P: Fn(u32) -> Option<bool>,
        C: FnOnce() -> Result<(), String>,
        S: FnOnce(u32),
    {
        let physical_name = match &self.physical_adapter_name {
            Some(name) => name.clone(),
            None => {
                log::warn!(
                    "No physical adapter device name available, skipping WinpkFilter IPv6 block"
                );
                return Ok(());
            }
        };
        let friendly_name = self
            .physical_adapter_friendly_name
            .clone()
            .unwrap_or_else(|| physical_name.clone());

        // IPv4-only ISP guard: SwiftTunnel needs an IPv4 default route to work.
        // If there isn't one, blocking IPv6 would leave the user with no
        // network at all. Bail out early with a typed error so the UI surfaces
        // the right message instead of "tunneling failed somewhere".
        if Self::get_default_route_info_for_targets(&[]).is_none() {
            log::error!(
                "No IPv4 default route found — refusing to block IPv6 (likely IPv6-only network)"
            );
            return Err(VpnError::SplitTunnelSetupFailed(
                "IPv6-only network: SwiftTunnel needs IPv4 connectivity to tunnel game traffic."
                    .to_string(),
            ));
        }

        if let Some(if_index) = self.physical_adapter_if_index {
            match ipv6_probe(if_index) {
                Some(true) => {
                    log::debug!(
                        "Selected adapter {} (if_index={}) has IPv6; installing WinpkFilter block filters",
                        friendly_name,
                        if_index
                    );
                }
                Some(false) => {
                    log::info!(
                        "Skipping WinpkFilter IPv6 block on {} (if_index={}): selected adapter has no IPv6 address/binding",
                        friendly_name,
                        if_index
                    );
                    return Ok(());
                }
                None => {
                    log::debug!(
                        "Could not determine IPv6 state for {} (if_index={}); falling back to WinpkFilter block filters",
                        friendly_name,
                        if_index
                    );
                }
            }
        }

        log::info!(
            "Blocking public IPv6 via WinpkFilter static filters (adapter: {}, SwiftTunnel is IPv4-only)",
            friendly_name
        );

        // Write the marker before installing the driver filters. If SwiftTunnel
        // crashes after the filter table is loaded, startup recovery can remove
        // our entries. The inverse race (marker without filters) is harmless
        // because removal only touches entries matching SwiftTunnel's filter
        // signature. Stale entries from a previous session are replaced by the
        // install merge itself.
        match install_recorded_ipv6_block(
            &mut self.ipv6_was_disabled,
            || write_ipv6_marker_winpkfilter(&friendly_name),
            || installer(&physical_name),
            cleanup,
            delete_ipv6_marker,
        ) {
            Ok(()) => {
                log::info!(
                    "Public IPv6 blocked on {} via WinpkFilter static filters — game traffic will use IPv4",
                    friendly_name
                );
                // Make apps fall back to IPv4 *instantly* instead of stalling on
                // the black-holed IPv6 the drop filters create (the "Connection
                // Error / half-loaded avatars on IPv6 wifi" reports).
                if let Some(if_index) = self.physical_adapter_if_index {
                    steer(if_index);
                }
                Ok(())
            }
            Err(e) => {
                log::warn!(
                    "Failed to install WinpkFilter IPv6 block filters on {}: {}",
                    friendly_name,
                    e
                );
                log::warn!(
                    "Refusing to continue without IPv6 outbound block. IPv6 traffic may bypass VPN."
                );
                Err(VpnError::SplitTunnelSetupFailed(format!(
                    "Could not safely prepare the IPv6 block. SwiftTunnel is IPv4-only, so the connection was stopped. Details: {e}"
                )))
            }
        }
    }

    /// Prefer IPv4 without deleting routes or changing router discovery.
    /// Static/custom routes skip optional steering; leak-prevention filters
    /// remain the separate backstop.
    #[cfg(windows)]
    fn steer_ipv6_default_route_off(if_index: u32) {
        match super::ipv6_route_recovery::steer(if_index) {
            Ok(true) => log::info!(
                "Temporarily ignoring learned IPv6 default routes on if_index {if_index}; original policy recorded"
            ),
            Ok(false) => log::debug!(
                "IPv6 default-route steering unnecessary or custom policy present on if_index {if_index}"
            ),
            Err(error) => log::warn!(
                "Optional IPv6 default-route steering skipped or remains pending: {error}"
            ),
        }
    }

    #[cfg(not(windows))]
    fn steer_ipv6_default_route_off(_if_index: u32) {}

    #[cfg(windows)]
    fn restore_ipv6_routes() -> bool {
        match super::ipv6_route_recovery::recover() {
            Ok(_) => true,
            Err(error) => {
                log::warn!("IPv6 default-route recovery remains pending: {error}");
                false
            }
        }
    }

    #[cfg(not(windows))]
    fn restore_ipv6_routes() -> bool {
        true
    }

    /// Block public IPv6 egress while the IPv4-only tunnel is active.
    ///
    /// SwiftTunnel is IPv4-only. If IPv6 is enabled, Roblox or Windows may prefer IPv6,
    /// causing traffic to bypass our IPv4 tunnel entirely. Blocking public IPv6/NAT64
    /// destinations forces game traffic back to IPv4 without rebinding the adapter.
    ///
    /// This is a common cause of "detection works but tunneling fails" - the process is
    /// detected, but its IPv6 traffic bypasses the VPN.
    pub fn disable_ipv6(&mut self) -> VpnResult<()> {
        self.disable_ipv6_with_full_dependencies(
            Self::install_winpkfilter_ipv6_block_for_adapter,
            has_ipv6_binding_native,
            remove_winpkfilter_ipv6_block_filters,
            Self::steer_ipv6_default_route_off,
        )
    }
    /// Restore IPv6 connectivity by removing the outbound block filters.
    ///
    /// Called when the VPN disconnects. The marker file records which method
    /// was used to block IPv6 in this session (current code uses WinpkFilter
    /// static filters; legacy markers from older installs used adapter binding
    /// or a Windows Firewall rule). The no-marker fallback also clears
    /// WinpkFilter static filters because every in-progress block this version
    /// writes uses that method.
    pub fn enable_ipv6(&mut self) {
        if !self.ipv6_was_disabled {
            return;
        }

        let friendly_name = self
            .physical_adapter_friendly_name
            .clone()
            .unwrap_or_default();

        log::info!(
            "Removing IPv6 outbound block (adapter: {})",
            if friendly_name.is_empty() {
                "<unknown>"
            } else {
                &friendly_name
            }
        );

        let restored = finish_recorded_ipv6_restore(
            &mut self.ipv6_was_disabled,
            || {
                restore_ipv6_from_marker().unwrap_or_else(|| {
                    // Legacy missing-marker fallback only removes our filter shapes.
                    remove_winpkfilter_ipv6_block_filters().is_ok()
                })
            },
            Self::restore_ipv6_routes,
            delete_ipv6_marker,
        );
        if restored {
            log::info!("IPv6 cleanup completed on {}", friendly_name);
        } else {
            log::warn!(
                "IPv6 cleanup incomplete on {}; recovery remains pending",
                friendly_name
            );
        }
    }

    /// Start parallel interception
    pub fn start(&mut self) -> VpnResult<()> {
        if self.active {
            return Ok(());
        }

        let physical_idx = self
            .physical_adapter_idx
            .ok_or_else(|| VpnError::SplitTunnel("Physical adapter not configured".to_string()))?;

        // Check before any binding/IPv6 changes or stop-flag reset, including
        // adapter rebinds that restart this same interceptor instance.
        prepare_worker_start(&self.stop_flag)?;

        let physical_name =
            Arc::new(self.physical_adapter_name.clone().ok_or_else(|| {
                VpnError::SplitTunnel("Physical adapter name not set".to_string())
            })?);
        // Persist recovery before binding, IPv6 changes or worker creation.
        // A failed write must never leave capture running without its record.
        super::tunnel_mode_recovery::write_tunnel_mode_marker(physical_name.as_ref()).map_err(
            |error| {
                log::error!("Could not save tunnel-mode recovery record before capture: {error}");
                VpnError::RecoveryRecordUnavailable
            },
        )?;

        let leaked = LEAKED_THREADS.load(Ordering::Relaxed);
        if leaked > 0 {
            log::warn!(
                "Previous network shutdowns exceeded their deadline {} time(s); all tracked workers have now exited",
                leaked
            );
        }

        log::info!(
            "Starting parallel interceptor with {} workers",
            self.num_workers
        );

        self.ensure_winpkfilter_binding()?;

        // Why we no longer disable LSO/TSO here (2.0.21):
        //
        // The previous "disable LSO via Set-NetAdapterAdvancedProperty"
        // approach was the last remaining adapter-property toggle in the
        // connect path. Each `Set-NetAdapterAdvancedProperty` call notifies
        // the NDIS stack via WMI, and on Realtek / Killer / USB-Ethernet /
        // some Intel NICs that triggers a transient adapter reset to apply
        // the new value — the same family of failure mode documented for
        // `Disable-NetAdapterBinding ms_tcpip6` further down. With users
        // reporting "SwiftTunnel kills my internet when I press Connect"
        // (2026-04 tushi report: route disappeared 4s into the session
        // while the background TSO-disable script was still landing
        // changes), the cost of bouncing the NIC turned out to be far
        // worse than the buffer-truncation correctness concern that
        // motivated the disable.
        //
        // What this means for tunneled traffic: super-segments larger than
        // MAX_PACKET_SIZE (1600 bytes, see top of file) are dropped instead
        // of truncated in the forwarding path. In practice this should be
        // rare for Roblox: game traffic is UDP (which has no segmentation
        // offload) and the TCP tunneling we do is for small Roblox
        // API/bootstrap calls whose payloads are normally well under the
        // MTU. If a future use case tunnels large TCP transfers and runs
        // into repeated drops, the right fix is a larger forwarding buffer
        // or software segmentation in the forward path, not bringing this
        // disable back.
        //
        // Existing on-disk TSO markers from older builds are still
        // restored on app launch by `tso_recovery::recover_tso_on_startup`,
        // so users upgrading from <=2.0.20 don't end up with LSO stuck off.

        // System disk traffic must bypass user-mode capture on network-booted
        // PCs. Do this before IPv6 changes or starting any packet workers.
        #[cfg(target_os = "windows")]
        {
            let count = super::diskless_passthrough::prepare_capture(
                crate::diskless::system_is_diskless(),
                self.physical_adapter_name.as_deref(),
                super::diskless_passthrough::install_for_adapter,
            )?;
            if count != 0 {
                log::info!(
                    "Diskless PC: {count} kernel pass filter(s) protect System traffic from interception"
                );
            }
        }

        // SwiftTunnel is IPv4-only. Block public IPv6 without rebinding the NIC.
        if let Err(error) = self.disable_ipv6() {
            #[cfg(target_os = "windows")]
            super::diskless_passthrough::remove_installed();
            return Err(error);
        }

        // Reset the panic cause alongside stop_flag. `workers_panic_cause` is
        // written by the reader/inbound-receiver threads on panic or budget
        // exhaustion, and is never cleared on its own. Without this reset, a
        // subsequent `stop()`+`start()` on the same `ParallelInterceptor`
        // (e.g. via `maybe_rebind_on_default_route_change`) would start with
        // the cause already asserted, and the next monitor tick would
        // immediately transition the freshly-restarted session
        // Connected→Error.
        self.workers_panic_cause.store(0, Ordering::Release);
        self.active = true;

        // Start cache refresher thread (single writer)
        let refresher_stop = Arc::clone(&self.stop_flag);
        let refresher_cache = Arc::clone(&self.process_cache);
        let refresh_now = Arc::clone(&self.refresh_now_flag);
        let refresh_condvar = Arc::clone(&self.refresh_condvar);
        let refresher_api_tunneling = Arc::clone(&self.api_tunneling_enabled);
        let refresher_failure = Arc::clone(&self.workers_panic_cause);
        let (initial_refresh_tx, initial_refresh_rx) = crossbeam_channel::bounded::<()>(1);
        self.refresher_handle = Some(thread::spawn(move || {
            let supervised_stop = Arc::clone(&refresher_stop);
            supervise_network_worker(
                "Process cache refresher",
                &supervised_stop,
                &refresher_failure,
                move || {
                    run_cache_refresher(
                        refresher_cache,
                        refresher_stop,
                        refresh_now,
                        refresh_condvar,
                        refresher_api_tunneling,
                        Some(initial_refresh_tx),
                    );
                    Ok(())
                },
            );
        }));

        if initial_refresh_rx
            .recv_timeout(Duration::from_millis(750))
            .is_err()
        {
            log::warn!(
                "Cache refresher initial warmup did not complete before packet reader start"
            );
        }

        // Reset throughput stats on start
        self.throughput_stats.reset();

        // One line a minute describing what the tunnel is costing this
        // machine.
        //
        // Frame rate complaints arrive with no evidence attached and the
        // per-worker lines alone cannot settle them: a worker at 70% of a core
        // is nothing on an idle machine and everything on a saturated one, and
        // the cost depends on things no report ever mentions. Whether the
        // adapter's segmentation offload is off, which moves that work onto the
        // CPU. Whether it is Wi-Fi. How much traffic is actually flowing. How
        // many cores there are to share.
        //
        // All of it in one grep-able line so a user's log answers the question
        // without a round trip.
        {
            let stop = Arc::clone(&self.stop_flag);
            let stats = self.worker_stats.clone();
            let throughput = self.throughput_stats.clone();
            let workers = self.num_workers;
            let cores = num_cpus::get_physical();
            let adapter = self
                .physical_adapter_friendly_name
                .clone()
                .or_else(|| self.physical_adapter_kind.clone())
                .unwrap_or_else(|| "unknown adapter".to_string());
            // Read the selected adapter by GUID, not a friendly-name wildcard.
            // Do not trust our own flag. We no longer switch
            // offload off on connect, so the flag is always false and would
            // have hidden the case that matters: a machine an older build left
            // with it disabled, whose marker has since been lost, doing packet
            // segmentation in software permanently.
            let offload_adapter = self
                .physical_adapter_name
                .as_deref()
                .and_then(Self::extract_guid_ascii_lowercase);

            self.monitor_handle = Some(thread::spawn(move || {
                const EVERY: Duration = Duration::from_secs(60);

                let mut last_cpu: Vec<u64> = vec![0; stats.len()];
                let mut last_packets = 0u64;
                let mut last_bytes = 0u64;
                let mut last_system = system_cpu_time_100ns();
                let mut last_at = Instant::now();

                // Read the configured LSO values once, without launching PowerShell.
                let offload_off = offload_adapter
                    .as_deref()
                    .and_then(super::tso_recovery::large_send_offload_is_disabled)
                    .unwrap_or(false);
                if offload_off {
                    log::warn!(
                        "large-send offload is disabled on this adapter, so the CPU is doing                          packet segmentation in software. SwiftTunnel no longer turns this off;                          an older build may have, and lost the marker that would have restored it."
                    );
                }

                // Diagnostics must not start a graphics trace just because a
                // tunnel is connected. The optional overlay owns FPS sampling;
                // these load counters only read already-published worker data.

                loop {
                    // Wake often enough to notice a disconnect, report rarely.
                    for _ in 0..(EVERY.as_secs() * 2) {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(500));
                    }
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }

                    let now = Instant::now();
                    let elapsed = now.duration_since(last_at).as_secs_f64();
                    last_at = now;
                    if elapsed <= 0.0 {
                        continue;
                    }

                    // Workers store their own CPU total on a timer, so this
                    // reads what they last published rather than sampling
                    // threads it does not own.
                    let mut ours_100ns = 0u64;
                    for (index, worker) in stats.iter().enumerate() {
                        let total = worker.cpu_time_100ns.load(Ordering::Relaxed);
                        ours_100ns += total.saturating_sub(last_cpu[index]);
                        last_cpu[index] = total;
                    }
                    let ours_cores = ours_100ns as f64 / (elapsed * 10_000_000.0);

                    let packets: u64 = stats
                        .iter()
                        .map(|w| w.packets_processed.load(Ordering::Relaxed))
                        .sum();
                    let bytes = throughput.bytes_tx.load(Ordering::Relaxed)
                        + throughput.bytes_rx.load(Ordering::Relaxed);
                    let packet_rate = packets.saturating_sub(last_packets) as f64 / elapsed;
                    let byte_rate = bytes.saturating_sub(last_bytes) as f64 / elapsed;
                    last_packets = packets;
                    last_bytes = bytes;

                    let system = match (last_system, system_cpu_time_100ns()) {
                        (Some((busy_before, total_before)), Some((busy, total))) => {
                            last_system = Some((busy, total));
                            let spent = total.saturating_sub(total_before);
                            if spent > 0 {
                                format!(
                                    "{:.0}%",
                                    busy.saturating_sub(busy_before) as f64 * 100.0 / spent as f64
                                )
                            } else {
                                "?".to_string()
                            }
                        }
                        (_, current) => {
                            last_system = current;
                            "?".to_string()
                        }
                    };

                    log::info!(
                        "load: tunnel using {:.0}% of one core ({:.0}% of {} cores, {} workers), \
                         machine {} busy, {:.0} pkt/s, {:.2} MB/s, on {}{}",
                        ours_cores * 100.0,
                        ours_cores * 100.0 / cores.max(1) as f64,
                        cores,
                        workers,
                        system,
                        packet_rate,
                        byte_rate / (1024.0 * 1024.0),
                        adapter,
                        if offload_off {
                            " with segmentation offload OFF, so the CPU is doing that work"
                        } else {
                            ""
                        },
                    );
                }
            }));
        }

        // Start packet reader/dispatcher thread
        let reader_stop = Arc::clone(&self.stop_flag);
        let num_workers = self.num_workers;
        let reader_cache = Arc::clone(&self.process_cache);
        let reader_worker_stats = self.worker_stats.clone();
        let reader_relay_ctx = self.relay_ctx.clone();
        let reader_throughput = self.throughput_stats.clone();
        let reader_detected_game_servers = Arc::clone(&self.detected_game_servers);
        let reader_auto_router = self.auto_router.clone();
        let reader_queue_overflow_mode = Arc::clone(&self.queue_overflow_mode);
        let reader_api_tunneling = Arc::clone(&self.api_tunneling_enabled);
        let reader_udp_tunneling = Arc::clone(&self.udp_tunneling_enabled);
        let reader_refresh_now = Arc::clone(&self.refresh_now_flag);
        let reader_refresh_condvar = Arc::clone(&self.refresh_condvar);
        let reader_panic_cause_flag = Arc::clone(&self.workers_panic_cause);
        self.reader_handle = Some(thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_packet_reader(
                    physical_idx,
                    physical_name,
                    reader_cache,
                    reader_worker_stats,
                    reader_relay_ctx,
                    reader_throughput,
                    reader_detected_game_servers,
                    reader_auto_router,
                    reader_queue_overflow_mode,
                    reader_api_tunneling,
                    reader_udp_tunneling,
                    reader_refresh_now,
                    reader_refresh_condvar,
                    reader_stop,
                    num_workers,
                )
            }));
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    log::error!("Packet reader error: {}", e);
                    record_worker_panic_cause(
                        &reader_panic_cause_flag,
                        if matches!(e, VpnError::PacketForwardingFailed(_)) {
                            WorkerPanicCause::PacketForwardingFailed
                        } else {
                            WorkerPanicCause::ReaderHandleLost
                        },
                    );
                }
                Err(panic_payload) => {
                    record_worker_panic_cause(
                        &reader_panic_cause_flag,
                        WorkerPanicCause::InternalThreadFailed,
                    );
                    let msg = if let Some(s) = panic_payload.downcast_ref::<&'static str>() {
                        (*s).to_string()
                    } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "<non-string panic payload>".to_string()
                    };
                    log::error!("Packet reader panicked: {}", msg);
                }
            }
        }));

        // Start V3 inbound receiver thread (reads from UdpRelay, injects to MSTCP)
        if let Some(ref relay_ctx) = self.relay_ctx {
            match self.create_inbound_config() {
                Ok(config) => {
                    let relay = Arc::clone(relay_ctx);
                    let inbound_stop = Arc::clone(&self.stop_flag);
                    let throughput = self.throughput_stats.clone();
                    let panic_cause_flag = Arc::clone(&self.workers_panic_cause);

                    self.inbound_receiver_handle = Some(thread::spawn(move || {
                        // Wrap in catch_unwind so a panic surfaces via
                        // workers_panic_cause instead of silently halting the
                        // injection path — otherwise the tunnel appears
                        // "connected" with zero throughput. Both a fatal error
                        // return and a panic are the InternalThreadFailed class:
                        // the NDIS adapter handle is still valid, the injection
                        // thread itself died.
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            run_v3_inbound_receiver(relay, config, inbound_stop, throughput)
                        }));
                        match result {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                record_worker_panic_cause(
                                    &panic_cause_flag,
                                    WorkerPanicCause::InternalThreadFailed,
                                );
                                log::error!(
                                    "V3 inbound receiver exited fatally — injection halted: {}",
                                    e
                                );
                            }
                            Err(panic_payload) => {
                                record_worker_panic_cause(
                                    &panic_cause_flag,
                                    WorkerPanicCause::InternalThreadFailed,
                                );
                                let msg =
                                    if let Some(s) = panic_payload.downcast_ref::<&'static str>() {
                                        (*s).to_string()
                                    } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                                        s.clone()
                                    } else {
                                        "<non-string panic payload>".to_string()
                                    };
                                log::error!(
                                    "V3 inbound receiver panicked — injection halted: {}",
                                    msg
                                );
                            }
                        }
                    }));
                    log::info!("V3 inbound receiver thread started (UDP relay)");
                }
                Err(err) => {
                    self.stop();
                    return Err(err);
                }
            }
        } else {
            log::info!("Inbound receiver NOT started (no relay_ctx)");
        }

        log::info!("Parallel interceptor started");
        Ok(())
    }

    /// Stop interception
    pub fn stop(&mut self) {
        if !self.active {
            return;
        }

        log::info!("Stopping parallel interceptor...");
        self.stop_flag.store(true, Ordering::Release);

        // Wait for threads with timeout to prevent hanging on stuck threads
        // Logging only, and it wakes twice a second to notice the stop flag,
        // so this joins quickly and nothing depends on the result.
        if let Some(handle) = self.monitor_handle.take() {
            let _ = handle.join();
        }

        if let Some(handle) = self.reader_handle.take()
            && !join_with_timeout(handle, "Reader")
        {
            // The reader thread is wedged inside ndisapi and had to be
            // abandoned — its adapter handle is effectively lost. First
            // write wins, so if the reader already reported its own cause
            // (panic / budget exhaustion) before getting stuck, that
            // more-specific cause is preserved.
            record_worker_panic_cause(
                &self.workers_panic_cause,
                WorkerPanicCause::ReaderHandleLost,
            );
            super::split_tunnel::SplitTunnelDriver::cleanup_stale_state();
        }

        if let Some(handle) = self.refresher_handle.take() {
            join_with_timeout(handle, "Refresher");
        }

        if let Some(handle) = self.inbound_receiver_handle.take() {
            join_with_timeout(handle, "Inbound");
        }

        self.active = false;

        // Log final aggregated stats from worker counters
        let tunneled: u64 = self
            .worker_stats
            .iter()
            .map(|s| s.packets_tunneled.load(Ordering::Relaxed))
            .sum();
        let bypassed: u64 = self
            .worker_stats
            .iter()
            .map(|s| s.packets_bypassed.load(Ordering::Relaxed))
            .sum();
        let total = tunneled + bypassed;
        log::info!(
            "Parallel interceptor stopped - {} total, {} tunneled ({:.1}%), {} bypassed",
            total,
            tunneled,
            if total > 0 {
                (tunneled as f64 / total as f64) * 100.0
            } else {
                0.0
            },
            bypassed
        );

        // Offload settings are left unchanged. Startup recovery still handles
        // records left by older versions that disabled LSO.

        // Re-enable IPv6 on physical adapter
        self.enable_ipv6();

        // Drop the diskless disk-traffic pass filters installed at start (a
        // no-op when none were). Stale entries after a crash are harmless -
        // they only PASS traffic the closed app wouldn't have touched anyway.
        #[cfg(target_os = "windows")]
        super::diskless_passthrough::remove_installed();

        // Final tunnel-mode verification for every exit path (clean reader
        // join where Drop ran, abandoned reader where the early
        // cleanup_stale_state contingency above ran, and Drop's own
        // `set_adapter_mode` silently failing). The marker written in
        // start() is deleted only when every adapter mode reads back as
        // default; otherwise it persists so startup recovery retries.
        let report = super::split_tunnel::SplitTunnelDriver::cleanup_stale_state_checked();
        if !finish_tunnel_mode_cleanup(
            report.fully_clean(),
            super::tunnel_mode_recovery::delete_tunnel_mode_marker,
        ) {
            log::error!(
                "Adapter reset or worker exit could not be verified on stop (open error: {:?}, errors: {:?}); \
                 keeping tunnel-mode marker for startup recovery",
                report.driver_open_error,
                report.errors
            );
        }
    }

    /// Re-bind the interceptor to the current active interface if needed.
    ///
    /// This handles common laptop/network scenarios:
    /// - User connects on Ethernet, then unplugs and switches to Wi-Fi
    /// - Dock/undock changes the default route while SwiftTunnel stays "connected"
    ///
    /// For PPP/point-to-point default routes (next-hop 0.0.0.0), we avoid strict
    /// default-route rebinding because the default IfIndex may refer to a WAN/PPP
    /// interface rather than the underlying physical NIC carrying frames.
    pub fn maybe_rebind_on_default_route_change(
        &mut self,
        vpn_adapter_name: &str,
        vpn_adapter_luid: u64,
    ) -> VpnResult<bool> {
        if !self.active {
            return Ok(false);
        }

        // Cooldown to avoid thrashing if the routing table is unstable.
        let now = Instant::now();
        if let Some(last) = self.last_rebind_at
            && now.duration_since(last) < Duration::from_secs(5)
        {
            return Ok(false);
        }
        if !route_change_check_due(self.last_route_check_at, now) {
            return Ok(false);
        }
        self.last_route_check_at = Some(now);

        let prev_default_if_index = self.default_route_if_index;
        let prev_default_next_hop = self.default_route_next_hop;
        let prev_default_source = self.default_route_source;
        let prev_default_target_ip = self.default_route_target_ip;
        let current_if_index = self.physical_adapter_if_index;
        let old_adapter_name_for_toast = self.physical_adapter_friendly_name.clone();

        let observed_game_targets: Vec<Ipv4Addr> =
            self.detected_game_servers.read().iter().copied().collect();
        let new_default_with_source =
            Self::get_default_route_info_for_targets(&observed_game_targets);
        let (new_default, new_default_source, new_default_target_ip) = match new_default_with_source
        {
            Some((info, source, target_ip)) => (Some(info), source, target_ip),
            None => (None, DefaultRouteSource::Unresolved, None),
        };
        let new_default_if_index = new_default.map(|d| d.if_index);
        let new_default_next_hop = new_default.map(|d| d.next_hop);
        let route_probe_resolved = new_default.is_some();

        // Route probes can transiently fail while the relay path is still moving traffic.
        // Treat that as diagnostic-only: preserve the known binding and wait for a
        // structured route owner before attempting a stop/start rebind.
        let new_network_signature = if route_probe_resolved {
            self.default_route_if_index = new_default_if_index;
            self.default_route_next_hop = new_default_next_hop;
            self.default_route_source = new_default_source;
            self.default_route_target_ip = new_default_target_ip;
            Some(Self::build_network_signature(
                self.default_route_source,
                new_default_if_index,
                new_default_next_hop,
            ))
        } else {
            log::debug!(
                "Default route probe unresolved during rebind check; preserving current adapter binding (current_if_index={:?}, stored_default_if_index={:?})",
                current_if_index,
                prev_default_if_index
            );
            None
        };

        let strict_default_route =
            new_default_next_hop.is_some() && new_default_next_hop != Some(0);

        let current_is_up = current_if_index.and_then(Self::is_interface_oper_up);
        let adapter_down = current_is_up == Some(false);

        let default_changed = strict_default_route
            && prev_default_if_index.is_some()
            && new_default_if_index.is_some()
            && prev_default_if_index != new_default_if_index;

        let default_mismatch = strict_default_route
            && current_if_index.is_some()
            && new_default_if_index.is_some()
            && current_if_index != new_default_if_index;

        if self.binding_preference.as_ref().is_some_and(|preference| {
            preference.source == BindingPreferenceSource::RememberedAuto
                && new_network_signature.as_deref().is_some_and(|signature| {
                    preference.network_signature.as_deref() != Some(signature)
                })
        }) {
            log::info!("Network signature changed; clearing remembered adapter binding preference");
            self.binding_preference = None;
            self.cached_override_used = false;
        }

        let manual_binding = self
            .binding_preference
            .as_ref()
            .is_some_and(|preference| preference.source == BindingPreferenceSource::Manual);
        let needs_rebind = Self::should_rebind_on_route_change(
            manual_binding,
            route_probe_resolved,
            adapter_down,
            default_changed,
            default_mismatch,
            &self.binding_stage,
        );

        if !needs_rebind {
            return Ok(false);
        }

        self.last_rebind_at = Some(now);

        log::warn!(
            "Split tunnel adapter rebind requested: current_if_index={:?} (up={:?}), prev_default_if_index={:?}, new_default_if_index={:?}, strict_default_route={}",
            current_if_index,
            current_is_up,
            prev_default_if_index,
            new_default_if_index,
            strict_default_route
        );

        let old_physical_adapter_idx = self.physical_adapter_idx;
        let old_physical_adapter_name = self.physical_adapter_name.clone();
        let old_physical_adapter_friendly_name = self.physical_adapter_friendly_name.clone();
        let old_physical_adapter_kind = self.physical_adapter_kind.clone();
        let old_physical_adapter_if_index = self.physical_adapter_if_index;
        let old_default_route_if_index = prev_default_if_index;
        let old_default_route_next_hop = prev_default_next_hop;
        let old_default_route_source = prev_default_source;
        let old_default_route_target_ip = prev_default_target_ip;
        let old_manual_binding_active = self.manual_binding_active;
        let old_cached_override_used = self.cached_override_used;
        let old_binding_preference = self.binding_preference.clone();
        let old_network_signature = self.active_network_signature.clone();
        let old_binding_reason = self.binding_reason.clone();
        let old_binding_stage = self.binding_stage.clone();
        let old_last_validation_result = self.last_validation_result.clone();
        let old_binding_candidates = self.binding_candidates.clone();
        let old_recommended_adapter_guid = self.recommended_adapter_guid.clone();
        let old_selected_adapter_seen_by_ndisrd = self.selected_adapter_seen_by_ndisrd;

        self.stop();

        if let Err(e) = self.find_adapters(vpn_adapter_name, vpn_adapter_luid) {
            log::error!(
                "Split tunnel rebind: adapter detection failed: {}. Restarting on previous adapter.",
                e
            );
            self.physical_adapter_idx = old_physical_adapter_idx;
            self.physical_adapter_name = old_physical_adapter_name;
            self.physical_adapter_friendly_name = old_physical_adapter_friendly_name;
            self.physical_adapter_kind = old_physical_adapter_kind;
            self.physical_adapter_if_index = old_physical_adapter_if_index;
            self.default_route_if_index = old_default_route_if_index;
            self.default_route_next_hop = old_default_route_next_hop;
            self.default_route_source = old_default_route_source;
            self.default_route_target_ip = old_default_route_target_ip;
            self.manual_binding_active = old_manual_binding_active;
            self.cached_override_used = old_cached_override_used;
            self.binding_preference = old_binding_preference;
            self.active_network_signature = old_network_signature;
            self.binding_reason = old_binding_reason;
            self.binding_stage = old_binding_stage;
            self.last_validation_result = old_last_validation_result;
            self.binding_candidates = old_binding_candidates;
            self.recommended_adapter_guid = old_recommended_adapter_guid;
            self.selected_adapter_seen_by_ndisrd = old_selected_adapter_seen_by_ndisrd;
        }

        if let Err(e) = self.start() {
            // Preserve a real reader-handle loss, but do not label a stalled
            // refresher/worker as a missing or broken driver.
            record_worker_panic_cause(
                &self.workers_panic_cause,
                if matches!(e, VpnError::NetworkWorkersStopping) {
                    WorkerPanicCause::InternalThreadFailed
                } else {
                    WorkerPanicCause::ReaderHandleLost
                },
            );
            return Err(e);
        }
        if let (Some(old_name), Some(new_name)) = (
            old_adapter_name_for_toast,
            self.physical_adapter_friendly_name.clone(),
        ) && old_name != new_name
        {
            crate::notification::show_notification(
                "SwiftTunnel adapter switched",
                &format!("Network changed: {} -> {}", old_name, new_name),
            );
        }
        Ok(true)
    }

    fn should_rebind_on_route_change(
        manual_binding: bool,
        route_probe_resolved: bool,
        adapter_down: bool,
        default_changed: bool,
        default_mismatch: bool,
        binding_stage: &str,
    ) -> bool {
        if !route_probe_resolved {
            return false;
        }

        if manual_binding {
            return adapter_down;
        }

        let mismatch_is_actionable = binding_stage == BindingStage::ExactRouteMatch.as_str();

        adapter_down || default_changed || (default_mismatch && mismatch_is_actionable)
    }

    /// Check if active
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns true if any internal thread (inbound receiver or reader) has
    /// panicked or returned a fatal error. The connection state machine polls
    /// this so a worker failure surfaces as a user-visible error instead of a
    /// silent stall.
    pub fn workers_panicked(&self) -> bool {
        self.workers_panic_cause.load(Ordering::Acquire) != 0
    }

    /// Returns the specific cause of the worker failure, if one has occurred.
    pub fn workers_panic_cause(&self) -> Option<WorkerPanicCause> {
        WorkerPanicCause::from_u8(self.workers_panic_cause.load(Ordering::Acquire))
    }

    /// Returns a clone of the internal `workers_panic_cause` flag so async tasks
    /// (e.g. the connection monitor in `connection.rs`) can observe it without
    /// holding a reference to this interceptor. Decode with
    /// [`WorkerPanicCause::from_u8`].
    pub fn workers_panic_cause_arc(&self) -> Arc<AtomicU8> {
        Arc::clone(&self.workers_panic_cause)
    }

    /// Get snapshot for external use
    pub fn get_snapshot(&self) -> Arc<ProcessSnapshot> {
        self.process_cache.get_snapshot()
    }

    /// Immediately register a process detected via ETW
    ///
    /// Called when ETW detects a watched process starting. This adds the
    /// PID → name mapping immediately, so when the first packet arrives,
    /// the process is already in our tunnel list.
    ///
    /// This fixes Error 279 when launching Roblox from the website:
    /// - Browser launches RobloxPlayerBeta.exe
    /// - ETW notifies us INSTANTLY (microseconds)
    /// - We register the process here
    /// - First packet arrives → process is already known → tunneled!
    pub fn register_process_immediate(&self, pid: u32, name: String) {
        self.process_cache.register_process_immediate(pid, name);
    }

    pub fn register_udp_port_immediate(&self, local_port: u16) {
        self.process_cache.register_udp_port_immediate(local_port);
    }

    pub fn has_cached_connection_for_pid(&self, pid: u32) -> bool {
        self.process_cache
            .get_snapshot()
            .has_connection_for_pid(pid)
    }

    /// Create InboundConfig for the optimized inbound receiver
    ///
    /// Returns an error if the injection adapter cannot be proven before startup succeeds.
    fn create_inbound_config(&self) -> VpnResult<InboundConfig> {
        let physical_name = self.physical_adapter_name.clone().ok_or_else(|| {
            VpnError::SplitTunnel(
                "create_inbound_config: physical adapter name missing".to_string(),
            )
        })?;

        // Open driver to get adapter MAC
        let driver = match ndisapi::Ndisapi::new("NDISRD") {
            Ok(d) => d,
            Err(e) => {
                return Err(VpnError::SplitTunnel(format!(
                    "create_inbound_config: failed to open driver: {}",
                    e
                )));
            }
        };

        let adapters = match driver.get_tcpip_bound_adapters_info() {
            Ok(a) => a,
            Err(e) => {
                return Err(VpnError::SplitTunnel(format!(
                    "create_inbound_config: failed to get adapters: {}",
                    e
                )));
            }
        };

        let adapter_mac: [u8; 6] = match adapters.iter().find(|a| a.get_name() == physical_name) {
            Some(a) => a.get_hw_address()[0..6].try_into().unwrap_or([0; 6]),
            None => {
                return Err(VpnError::SplitTunnel(format!(
                    "create_inbound_config: physical adapter '{}' not found",
                    physical_name
                )));
            }
        };

        log::info!(
            "create_inbound_config: adapter={}, MAC={:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            physical_name,
            adapter_mac[0],
            adapter_mac[1],
            adapter_mac[2],
            adapter_mac[3],
            adapter_mac[4],
            adapter_mac[5],
        );

        Ok(InboundConfig {
            physical_adapter_name: physical_name,
            adapter_mac,
        })
    }
}

impl Drop for ParallelInterceptor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderTunnelAction {
    Consumed,
    BypassPhysical,
}

fn forwardable_tunnel_ip_packet(data: &[u8]) -> Option<&[u8]> {
    let ip_start = parse_ipv4_header_offset(data)?;
    let ip_packet = &data[ip_start..];
    if ip_packet.len() < 20 {
        return None;
    }

    let ihl = ((ip_packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip_packet.len() < ihl {
        return None;
    }

    let total_len = ipv4_declared_total_len(ip_packet)?;
    if total_len < ihl {
        log_tunnel_forwarding_drop_sampled(
            "malformed IPv4 total length is smaller than header length",
            total_len,
            ihl,
        );
        return None;
    }
    if ip_packet.len() < total_len {
        log_tunnel_forwarding_drop_sampled(
            "captured IPv4 payload is shorter than its total length",
            ip_packet.len(),
            total_len,
        );
        return None;
    }

    if total_len > MAX_PACKET_SIZE {
        log_tunnel_forwarding_drop_sampled(
            "IPv4 payload exceeds forwarding buffer",
            total_len,
            MAX_PACKET_SIZE,
        );
        return None;
    }

    Some(&ip_packet[..total_len])
}

#[cfg(test)]
fn packet_work_data_for_tunnel(data: &[u8]) -> Option<ArrayVec<u8, MAX_PACKET_SIZE>> {
    if data.len() > MAX_PACKET_SIZE {
        log_tunnel_forwarding_drop_sampled(
            "Ethernet frame exceeds worker buffer",
            data.len(),
            MAX_PACKET_SIZE,
        );
        return None;
    }

    let mut packet_data: ArrayVec<u8, MAX_PACKET_SIZE> = ArrayVec::new();
    packet_data
        .try_extend_from_slice(data)
        .expect("worker packet data length is checked before copy");

    Some(packet_data)
}

fn bounded_intermediate_buffer_data(packet: &ndisapi::IntermediateBuffer) -> Option<&[u8]> {
    let len = packet.get_length() as usize;
    let max_len = packet.buffer.0.len();
    if len > max_len {
        log_tunnel_forwarding_drop_sampled(
            "driver reported packet length beyond IntermediateBuffer capacity",
            len,
            max_len,
        );
        return None;
    }

    Some(&packet.buffer.0[..len])
}

/// Forward an already-classified V3 packet from the reader thread.
///
/// This removes the previous reader -> worker channel hop for the common V3
/// case. The UDP relay still owns the actual Winsock send on its dedicated
/// sender thread, so the reader only does checksum repair plus a bounded queue
/// enqueue before returning to drain NDIS.
fn forward_tunneled_packet_from_reader(
    data: &[u8],
    relay: &super::udp_relay::UdpRelay,
    stats: &WorkerStats,
    throughput: &ThroughputStats,
    detected_game_servers: &parking_lot::RwLock<std::collections::HashSet<Ipv4Addr>>,
    auto_router: Option<&Arc<super::auto_routing::AutoRouter>>,
    queue_overflow_mode: QueueOverflowMode,
) -> ReaderTunnelAction {
    let packet_len = data.len() as u64;

    let ip_packet = match forwardable_tunnel_ip_packet(data) {
        Some(packet) => packet,
        None => return ReaderTunnelAction::Consumed,
    };

    let dst_ip = Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);
    if is_roblox_game_server_ip(dst_ip)
        && let Some(auto_router) = auto_router
        && auto_router.is_lookup_pending(dst_ip)
    {
        return ReaderTunnelAction::Consumed;
    }

    if auto_routing_candidate_dst_ip(data) == Some(dst_ip) {
        if let Some(mut servers) = detected_game_servers.try_write()
            && (servers.len() < MAX_DETECTED_GAME_SERVERS || servers.contains(&dst_ip))
            && servers.insert(dst_ip)
        {
            log::info!("Game server detected: {} (tunneled by SwiftTunnel)", dst_ip);
        }

        if let Some(auto_router) = auto_router {
            auto_router.evaluate_game_server(dst_ip);
            if auto_router.is_lookup_pending(dst_ip) {
                return ReaderTunnelAction::Consumed;
            }
        }
    }

    if matches!(
        relay.relay_health(),
        super::udp_relay::RelayHealthState::Dead
    ) {
        // Health does not authorize a source-path change. TCP, cloud game
        // traffic, fragments and Drop policy must remain captured even while
        // the connection monitor gives the relay time to recover.
        let action = match queue_overflow_action(queue_overflow_mode, data) {
            QueueFullAction::Drop => ReaderTunnelAction::Consumed,
            QueueFullAction::Bypass => ReaderTunnelAction::BypassPhysical,
        };
        let event = READER_DEAD_RELAY_ACTIONS.fetch_add(1, Ordering::Relaxed) + 1;
        if event <= 5 || event.is_power_of_two() {
            log::warn!(
                "Reader direct relay: relay is dead, applying captured-packet policy {:?} (event #{})",
                action,
                event
            );
        }
        return action;
    }

    let forward_result = relay.forward_outbound_fast_in_place(ip_packet, |inner, max_inner| {
        clamp_tcp_mss_for_relay(inner, max_inner);
        fix_packet_checksums(inner);
    });

    match forward_result {
        Ok(super::udp_relay::RelaySendOutcome::Enqueued(sent)) => {
            stats.packets_tunneled.fetch_add(1, Ordering::Relaxed);
            stats
                .bytes_tunneled
                .fetch_add(packet_len, Ordering::Relaxed);
            throughput.add_tx(packet_len);
            let forwarded = READER_DIRECT_RELAY_FORWARDED.fetch_add(1, Ordering::Relaxed) + 1;
            if sent > 0 && forwarded <= 5 {
                log::info!(
                    "Reader direct relay: forwarded packet #{} ({} bytes)",
                    forwarded,
                    sent
                );
            }
        }
        Ok(super::udp_relay::RelaySendOutcome::Backpressure) => {
            let errors = READER_DIRECT_RELAY_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            if errors <= 10 || errors.is_multiple_of(100) {
                log::warn!(
                    "Reader direct relay: sender backpressure ({} total)",
                    errors
                );
            }
            if queue_overflow_action(queue_overflow_mode, data) == QueueFullAction::Bypass {
                return ReaderTunnelAction::BypassPhysical;
            }
        }
        Ok(super::udp_relay::RelaySendOutcome::Oversize) => {
            let errors = READER_DIRECT_RELAY_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            if errors <= 10 || errors.is_multiple_of(100) {
                log::warn!(
                    "Reader direct relay: oversized tunnel packet dropped ({} total)",
                    errors
                );
            }
        }
        Err(e) => {
            let errors = READER_DIRECT_RELAY_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            if errors <= 10 || errors.is_multiple_of(100) {
                log::warn!(
                    "Reader direct relay: forward failed ({} total): {}",
                    errors,
                    e
                );
            }
            if errors.is_multiple_of(100) {
                relay.check_health();
            }
        }
    }

    ReaderTunnelAction::Consumed
}

/// Packet reader thread - reads from ndisapi and forwards V3 tunnel traffic directly
#[allow(clippy::too_many_arguments)]
fn run_packet_reader(
    physical_idx: usize,
    physical_name: Arc<String>,
    process_cache: Arc<LockFreeProcessCache>,
    worker_stats: Vec<Arc<WorkerStats>>,
    relay_ctx: Option<Arc<super::udp_relay::UdpRelay>>,
    throughput: ThroughputStats,
    detected_game_servers: Arc<parking_lot::RwLock<std::collections::HashSet<Ipv4Addr>>>,
    auto_router: Option<Arc<super::auto_routing::AutoRouter>>,
    queue_overflow_mode: Arc<std::sync::atomic::AtomicU8>,
    api_tunneling_enabled: Arc<AtomicBool>,
    udp_tunneling_enabled: Arc<AtomicBool>,
    refresh_now: Arc<AtomicBool>,
    refresh_condvar: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    stop_flag: Arc<AtomicBool>,
    num_workers: usize,
) -> VpnResult<()> {
    use ndisapi::{DirectionFlags, EthMRequest, EthMRequestMut, FilterFlags, IntermediateBuffer};

    const BATCH_SIZE: usize = 64; // Read up to 64 packets per syscall
    super::udp_relay::boost_tunnel_thread_priority("packet-reader");

    log::info!(
        "Packet reader started (physical idx: {}, name: '{}', {} workers)",
        physical_idx,
        physical_name,
        num_workers
    );
    if relay_ctx.is_some() {
        log::info!("Packet reader: V3 direct relay fast path enabled");
    }

    // Routing decisions are made here (reader thread) so bypass traffic never hits workers.
    let mut snapshot = process_cache.get_snapshot();
    let mut snapshot_version = snapshot.version;
    let mut inline_cache: InlineCache = ahash::AHashMap::with_capacity(1024);
    let mut cloud_routes = super::cloud_game_routes::CloudGameRoutes::new(&snapshot);
    let mut adapter_sends = PassthroughSendHealth::default();
    let mut mstcp_sends = PassthroughSendHealth::default();
    let mut roblox_auth_trace = super::bypass_diag::RobloxAuthTrace::default();
    // A short, bounded wait for the existing background owner-table reader.
    // No IP Helper calls or sleeps are added to the packet path.
    const MAX_CLOUD_PENDING: usize = 64;
    let mut cloud_pending: Vec<(Instant, IntermediateBuffer)> = Vec::new();
    let mut last_cloud_refresh: Option<Instant> = None;

    // Bundle the per-run driver/adapter/event so we can rebind atomically.
    // Each acquire() opens a fresh NDISRD handle and re-enumerates adapters,
    // which is the only way to recover from a stale adapter handle.
    struct ReaderBindings {
        driver: ndisapi::Ndisapi,
        physical_handle: HANDLE,
        event: HANDLE,
    }

    // RAII fallback for the event handle in case set_packet_event / set_adapter_mode
    // fails partway through acquire().
    struct EventGuard(HANDLE);
    impl Drop for EventGuard {
        fn drop(&mut self) {
            let raw_handle = self.0.0 as isize;
            if raw_handle != 0 && raw_handle != -1 {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    impl ReaderBindings {
        fn acquire(physical_name: &str) -> VpnResult<Self> {
            let driver = ndisapi::Ndisapi::new("NDISRD")
                .map_err(|e| VpnError::SplitTunnel(format!("Failed to open driver: {}", e)))?;

            let adapters = driver
                .get_tcpip_bound_adapters_info()
                .map_err(|e| VpnError::SplitTunnel(format!("Failed to get adapters: {}", e)))?;

            // Match by adapter device name (e.g. "\DEVICE\{GUID}") rather than
            // index — if a device list change reordered adapters between the
            // initial enumeration and this acquire(), the index could now point
            // at a different NIC. The name/GUID is stable for the physical
            // device.
            let adapter = adapters
                .iter()
                .find(|a| a.get_name() == physical_name)
                .ok_or_else(|| {
                    VpnError::SplitTunnel(format!(
                        "Physical adapter '{}' not found during reader bind (removed/renamed?)",
                        physical_name
                    ))
                })?;

            let physical_handle = adapter.get_handle();

            let event: HANDLE = unsafe {
                CreateEventW(None, true, false, None)
                    .map_err(|e| VpnError::SplitTunnel(format!("Failed to create event: {}", e)))?
            };

            // If the ndisapi calls below fail, the guard closes the event on
            // the early return path.
            let event_guard = EventGuard(event);

            driver
                .set_packet_event(physical_handle, event)
                .map_err(|e| VpnError::SplitTunnel(format!("Failed to set packet event: {}", e)))?;

            driver
                .set_adapter_mode(physical_handle, FilterFlags::MSTCP_FLAG_SENT_RECEIVE_TUNNEL)
                .map_err(|e| VpnError::SplitTunnel(format!("Failed to set adapter mode: {}", e)))?;

            // Transfer event ownership into the bindings — the guard should
            // NOT close the event now. `Drop for ReaderBindings` takes over.
            std::mem::forget(event_guard);

            Ok(Self {
                driver,
                physical_handle,
                event,
            })
        }
    }

    // Drop handles teardown for every exit path (normal loop break, Err
    // return, panic caught by the outer wrapper, `bindings = None` on rebind).
    // Without this, a budget-exhausted `return Err` or a panic-through-unwind
    // would leave the physical NIC stuck in `MSTCP_FLAG_SENT_RECEIVE_TUNNEL`
    // with no reader draining ndisrd's queue, stalling ALL traffic on that
    // adapter (not just tunneled apps).
    impl Drop for ReaderBindings {
        fn drop(&mut self) {
            let _ = self
                .driver
                .set_adapter_mode(self.physical_handle, FilterFlags::default());
            let raw = self.event.0 as isize;
            if raw != 0 && raw != -1 {
                unsafe {
                    let _ = CloseHandle(self.event);
                }
            }
            // self.driver drops after this, closing its \\.\NDISRD handle.
        }
    }

    // `physical_idx` is still logged for operator continuity (see startup
    // log above), but from here on we look up the adapter by `physical_name`
    // so the reader can rebind even if device enumeration reorders.
    //
    // `bindings: Option<_>` lets a failed `acquire()` during recovery NOT
    // count against `READER_MAX_REBINDS` — only observed `read_packets`
    // errors do. Previously a single read error followed by two acquire
    // flakes could exhaust a "budget of 3" on the second iteration; now the
    // budget specifically covers 3 real read errors.
    //
    // Initial acquire is retried with a bounded budget: returning `Err` here
    // flips `workers_panicked` via the catch_unwind wrapper in `start()`,
    // which the monitor turns into a Connected→Error transition and the UI
    // renders as "Split tunnel driver not available. Install" — misleading
    // when the real issue is that the adapter hasn't finished settling
    // after `ensure_winpkfilter_binding` toggled the NDISRD binding. On
    // binding-sensitive stacks `set_packet_event` / `set_adapter_mode`
    // inside `acquire()` can fail transiently in the first 1–3s post-
    // enable, which caused users to click Connect 2–3 times before it
    // "took" and to get a no-op "install driver" prompt on the failure.
    //
    // Bound kept small (~3s worst case) so a truly-missing adapter still
    // surfaces within a few seconds instead of the reader spinning
    // forever with the UI stuck at Connected + 0 traffic.
    const INITIAL_ACQUIRE_MAX_ATTEMPTS: u32 = 15;
    const INITIAL_ACQUIRE_BACKOFF: Duration = Duration::from_millis(200);
    let mut bindings: Option<ReaderBindings> = {
        let mut attempts: u32 = 0;
        loop {
            if stop_flag.load(Ordering::Acquire) {
                return Ok(());
            }
            match ReaderBindings::acquire(physical_name.as_ref()) {
                Ok(b) => {
                    if attempts > 0 {
                        log::info!(
                            "Reader: initial bind succeeded on attempt {}/{}",
                            attempts + 1,
                            INITIAL_ACQUIRE_MAX_ATTEMPTS,
                        );
                    }
                    break Some(b);
                }
                Err(e) => {
                    attempts += 1;
                    if attempts >= INITIAL_ACQUIRE_MAX_ATTEMPTS {
                        log::error!(
                            "Reader: initial bind failed after {} attempts: {}",
                            INITIAL_ACQUIRE_MAX_ATTEMPTS,
                            e,
                        );
                        return Err(e);
                    }
                    log::warn!(
                        "Reader: initial bind attempt {}/{} failed: {} (retrying after {}ms)",
                        attempts,
                        INITIAL_ACQUIRE_MAX_ATTEMPTS,
                        e,
                        INITIAL_ACQUIRE_BACKOFF.as_millis(),
                    );
                    if interruptible_sleep(INITIAL_ACQUIRE_BACKOFF, &stop_flag) {
                        return Ok(());
                    }
                }
            }
        }
    };
    let mut rebind = RebindState::new(READER_MAX_REBINDS, &REBIND_BACKOFFS);

    let mut packets: Vec<IntermediateBuffer> = vec![Default::default(); BATCH_SIZE];
    let mut passthrough_to_adapter: EthMRequest<BATCH_SIZE>;
    let mut passthrough_to_mstcp: EthMRequest<BATCH_SIZE>;
    // Set when the previous read filled the whole batch: the driver queue may
    // still hold packets, so read again without waiting on the event.
    let mut drain_more = false;
    // Event wakes since the last read that returned packets which found the
    // queue empty. See `reader_can_ignore_empty_wake`.
    let mut empty_wakes = 0u32;

    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        // Re-acquire handles if a prior read error dropped them. Acquire
        // failures may be transient after a driver reset. They have a separate
        // settling deadline since the read-error budget cannot advance while
        // there is no handle to read from.
        if bindings.is_none() {
            match ReaderBindings::acquire(physical_name.as_ref()) {
                Ok(new) => {
                    log::info!(
                        "Reader: rebind attempt {}/{} acquired fresh handles, resuming read loop",
                        rebind.attempts(),
                        READER_MAX_REBINDS
                    );
                    bindings = Some(new);
                }
                Err(acquire_err) => {
                    let backoff = match rebind
                        .record_acquire_error(Instant::now(), stop_flag.load(Ordering::Acquire))
                    {
                        RebindDecision::Stop => break,
                        RebindDecision::Fatal => {
                            stop_flag.store(true, Ordering::Release);
                            return Err(VpnError::SplitTunnel(format!(
                                "adapter handles could not be restored within {} seconds: {}",
                                READER_REACQUIRE_TIMEOUT.as_secs(),
                                acquire_err
                            )));
                        }
                        RebindDecision::Backoff(delay) => delay,
                    };
                    log::warn!(
                        "Reader: rebind attempt {}/{} failed to re-acquire handles: {} (will retry)",
                        rebind.attempts(),
                        READER_MAX_REBINDS,
                        acquire_err
                    );
                    if interruptible_sleep(backoff, &stop_flag) {
                        break;
                    }
                    continue;
                }
            }
        }
        let b = bindings
            .as_ref()
            .expect("bindings is Some after acquire above");

        // Wait for packet event with reasonable timeout
        // The event is signaled by ndisapi driver when packets are available
        // Using 100ms timeout allows responsive stop_flag checking while
        // avoiding 1000Hz polling that wastes CPU when idle
        // (When packets arrive, event signals immediately - no added latency)
        //
        // Packets held for an owner lookup are replayed on the next pass, so
        // wake sooner while any are waiting instead of after the full 100ms.
        let wait_result = if drain_more {
            WAIT_OBJECT_0
        } else {
            let timeout_ms = reader_wait_timeout_ms(!cloud_pending.is_empty());
            unsafe { WaitForSingleObject(b.event, timeout_ms) }
        };
        let draining = std::mem::take(&mut drain_more);
        if wait_result == WAIT_OBJECT_0 {
            // Reset before reading, not after the batch. The event is
            // manual-reset: clearing it after processing would also clear a
            // signal for packets that arrived mid-batch, leaving them queued
            // until the next arrival or the 100ms timeout.
            unsafe {
                let _ = ResetEvent(b.event);
            }
        }
        if wait_result == WAIT_TIMEOUT {
            // A timeout is the normal idle path. Do not call read_packets()
            // with an empty queue: WinpkFilter can report ERROR_INVALID_PARAMETER
            // for that case, which is not a stale driver handle.
            let prior = rebind.record_success();
            if prior > 0 {
                log::info!(
                    "Reader: recovered after {} rebind attempt(s) - packet event wait is healthy",
                    prior
                );
            }
            if cloud_pending.is_empty() {
                continue;
            }
        }

        if wait_result == WAIT_FAILED {
            let e = windows::core::Error::from_thread();
            match rebind.record_error(stop_flag.load(Ordering::Acquire)) {
                RebindDecision::Stop => break,
                RebindDecision::Fatal => {
                    log::error!(
                        "Reader: packet event wait failed ({}); rebind budget ({}) exhausted, stopping reader loop",
                        e,
                        READER_MAX_REBINDS
                    );
                    stop_flag.store(true, Ordering::Release);
                    return Err(VpnError::SplitTunnel(format!(
                        "packet event wait failed after {} rebinds: {}",
                        READER_MAX_REBINDS, e
                    )));
                }
                RebindDecision::Backoff(backoff) => {
                    log::warn!(
                        "Reader: packet event wait failed ({}); rebind attempt {}/{} after {}ms backoff",
                        e,
                        rebind.attempts(),
                        READER_MAX_REBINDS,
                        backoff.as_millis()
                    );
                    bindings = None;
                    if interruptible_sleep(backoff, &stop_flag) {
                        break;
                    }
                    continue;
                }
            }
        }

        if wait_result != WAIT_OBJECT_0 && wait_result != WAIT_TIMEOUT {
            log::warn!(
                "Reader: unexpected packet event wait result: {:?}",
                wait_result
            );
            continue;
        }

        // Read batch of packets
        let mut to_read = EthMRequestMut::from_iter(b.physical_handle, packets.iter_mut());

        let read_result = if wait_result == WAIT_TIMEOUT {
            Ok(0)
        } else {
            b.driver.read_packets::<BATCH_SIZE>(&mut to_read)
        };
        let packets_read = match read_result {
            Ok(n) => {
                // A successful read_packets IOCTL is itself the signal that
                // the handle is healthy. `Ok(0)` is also benign here: the
                // event can race with another reader/drain boundary, but the
                // IOCTL still succeeded.
                let prior = rebind.record_success();
                if prior > 0 {
                    log::info!(
                        "Reader: recovered after {} rebind attempt(s) — handle is healthy",
                        prior
                    );
                }
                if n > 0 {
                    empty_wakes = 0;
                }
                n
            }
            // A follow-up read after a full batch can find the queue empty,
            // which WinpkFilter reports as an error. That is not a dead handle.
            Err(ref error) if reader_can_ignore_drain_error(draining, error) => 0,
            // So can a wake whose packets the previous read already took.
            Err(ref error) if reader_can_ignore_empty_wake(empty_wakes, error) => {
                empty_wakes += 1;
                0
            }
            Err(e) => {
                empty_wakes = 0;
                match rebind.record_error(stop_flag.load(Ordering::Acquire)) {
                    RebindDecision::Stop => break,
                    RebindDecision::Fatal => {
                        log::error!(
                            "Reader: driver.read_packets failed ({}); rebind budget ({}) exhausted, stopping reader loop",
                            e,
                            READER_MAX_REBINDS
                        );
                        stop_flag.store(true, Ordering::Release);
                        // `bindings` drops on return, so Drop resets adapter
                        // mode and closes the event even on the error path.
                        return Err(VpnError::SplitTunnel(format!(
                            "driver.read_packets failed after {} rebinds: {}",
                            READER_MAX_REBINDS, e
                        )));
                    }
                    RebindDecision::Backoff(backoff) => {
                        log::warn!(
                            "Reader: driver.read_packets failed ({}); rebind attempt {}/{} after {}ms backoff",
                            e,
                            rebind.attempts(),
                            READER_MAX_REBINDS,
                            backoff.as_millis()
                        );

                        // Drop the dead bindings so Drop resets adapter mode
                        // on the old handle and closes the event; the next
                        // iteration re-acquires via the is_none() branch.
                        bindings = None;

                        // Give NDIS a moment to settle before reopening.
                        // Interruptible so disconnect during backoff is instant.
                        if interruptible_sleep(backoff, &stop_flag) {
                            break;
                        }

                        continue;
                    }
                }
            }
        };

        drain_more = packets_read == BATCH_SIZE;
        if packets_read == 0 && cloud_pending.is_empty() {
            continue;
        }

        // Load routing settings once per batch (cheap atomic loads).
        let api_tunneling = api_tunneling_enabled.load(Ordering::Relaxed);
        let udp_tunneling = udp_tunneling_enabled.load(Ordering::Relaxed);

        // Refresh process snapshot once per batch (cheap atomic load) so routing decisions
        // track new processes/connection tables without per-packet ArcSwap loads.
        let new_snapshot = process_cache.get_snapshot();
        if new_snapshot.version != snapshot_version {
            snapshot_version = new_snapshot.version;
            prune_inline_cache_on_snapshot_refresh(&mut inline_cache, &new_snapshot);
        }
        snapshot = new_snapshot;

        // Prepare passthrough queues
        passthrough_to_adapter = EthMRequest::new(b.physical_handle);
        passthrough_to_mstcp = EthMRequest::new(b.physical_handle);
        let replay = std::mem::take(&mut cloud_pending);
        let cloud_now = Instant::now();

        // Dispatch packets to workers using source-port hash or fragment metadata hash.
        for (held_since, packet) in replay
            .iter()
            .map(|(since, packet)| (Some(*since), packet))
            .chain(
                packets
                    .iter()
                    .take(packets_read)
                    .map(|packet| (None, packet)),
            )
        {
            // A replay can add one batch. Flush before borrowing another packet.
            if passthrough_to_adapter.get_packet_number() as usize == BATCH_SIZE {
                adapter_sends.forward(
                    "network adapter",
                    passthrough_to_adapter.get_packet_number(),
                    stop_flag.load(Ordering::Acquire),
                    || {
                        b.driver
                            .send_packets_to_adapter::<BATCH_SIZE>(&passthrough_to_adapter)
                    },
                )?;
                passthrough_to_adapter = EthMRequest::new(b.physical_handle);
            }
            let direction_flags = packet.get_device_flags();
            let is_outbound = direction_flags == DirectionFlags::PACKET_FLAG_ON_SEND;
            let Some(data) = bounded_intermediate_buffer_data(packet) else {
                continue;
            };

            if is_outbound {
                // Select worker for UDP/TCP packets. For non-initial UDP fragments with very
                // short tails, ports may be absent; use fragment metadata hash instead.
                if let Some(worker_id) = select_worker_id_for_outbound_packet(data, num_workers) {
                    let packet_len = data.len() as u64;

                    // Decide routing here to keep bypass traffic out of the workers.
                    let cloud_ip = parse_ipv4_header_offset(data).map(|offset| &data[offset..]);
                    let cloud_action = cloud_ip.and_then(|ip| {
                        cloud_routes.classify(ip, &snapshot, udp_tunneling, cloud_now)
                    });
                    if cloud_action == Some(super::cloud_game_routes::Route::Hold) {
                        let since = held_since.unwrap_or(cloud_now);
                        if cloud_now.saturating_duration_since(since)
                            >= super::cloud_game_routes::OWNER_WAIT
                        {
                            // Orphan fragments cannot safely be attributed to a process.
                            continue;
                        }
                        if cloud_pending.len() < MAX_CLOUD_PENDING {
                            cloud_pending.push((since, *packet));
                            if last_cloud_refresh.is_none_or(|last| {
                                cloud_now.saturating_duration_since(last)
                                    >= Duration::from_millis(100)
                            }) {
                                last_cloud_refresh = Some(cloud_now);
                                refresh_now.store(true, Ordering::Release);
                                let (lock, cvar) = &*refresh_condvar;
                                if let Ok(mut signaled) = lock.lock() {
                                    *signaled = true;
                                    cvar.notify_one();
                                }
                            }
                        }
                        // Queue overflow drops instead of leaking a handshake direct.
                        continue;
                    }
                    let should_tunnel = match cloud_action {
                        Some(super::cloud_game_routes::Route::Relay) => true,
                        Some(super::cloud_game_routes::Route::Direct) => false,
                        _ => should_route_to_vpn_with_routing_flags(
                            data,
                            &snapshot,
                            &mut inline_cache,
                            api_tunneling,
                            udp_tunneling,
                        ),
                    };

                    // Auto-routing whitelist bypass: if bypass is active, tunnel-eligible packets
                    // should be passed through to the physical adapter instead.
                    let auto_routing_bypass =
                        should_tunnel && auto_router.as_ref().is_some_and(|r| r.is_bypassed());

                    let auto_action =
                        if cloud_action == Some(super::cloud_game_routes::Route::Direct) {
                            AutoRoutingPacketAction::Pass
                        } else {
                            auto_routing_packet_action(data, auto_router.as_ref(), should_tunnel)
                        };

                    if let Some((_, src_port, dst_ip, dst_port)) = voice_flow_endpoints(data) {
                        log::trace!(
                            "VOICE out: :{} -> {}:{} len={} tunnel={} bypass={} action={:?}",
                            src_port,
                            dst_ip,
                            dst_port,
                            packet_len,
                            should_tunnel,
                            auto_routing_bypass,
                            auto_action
                        );
                    }

                    if auto_action == AutoRoutingPacketAction::Hold {
                        continue;
                    }

                    if let Some(ip) = cloud_ip
                        && ip.get(9) == Some(&6) // TCP
                        && roblox_auth_trace.has_room()
                        && super::bypass_diag::is_enabled()
                    {
                        record_roblox_auth_route(
                            &mut roblox_auth_trace,
                            ip,
                            should_tunnel && !auto_routing_bypass,
                        );
                    }

                    if !should_tunnel || auto_routing_bypass {
                        if cloud_action.is_some()
                            && let Some(ip) = cloud_ip
                        {
                            cloud_routes.keep_direct(ip);
                        }
                        // Batch passthrough (much cheaper than per-packet bypass reinjection).
                        let _ = passthrough_to_adapter.push(packet);

                        // Throughput accounting for game traffic that is
                        // handled but deliberately not relayed (TCP without
                        // Route Assist, whitelisted-region bypass) so the UI
                        // graph reflects it.
                        if auto_routing_bypass
                            || packet_is_tunnel_process_flow(
                                data,
                                &snapshot,
                                FlowAccountingDirection::Outbound,
                            )
                        {
                            throughput.add_direct_tx(packet_len);
                        }

                        // Keep diagnostics accurate (bypass packets won't reach workers anymore).
                        if let Some(stats) = worker_stats.get(worker_id) {
                            stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                            stats
                                .bytes_bypassed
                                .fetch_add(packet_len, Ordering::Relaxed);
                        }
                        continue;
                    }

                    if let (Some(relay), Some(stats)) =
                        (relay_ctx.as_ref(), worker_stats.get(worker_id))
                    {
                        match forward_tunneled_packet_from_reader(
                            data,
                            relay,
                            stats,
                            &throughput,
                            &detected_game_servers,
                            auto_router.as_ref(),
                            if cloud_action.is_some() {
                                QueueOverflowMode::Drop
                            } else {
                                QueueOverflowMode::from_u8(
                                    queue_overflow_mode.load(Ordering::Relaxed),
                                )
                            },
                        ) {
                            ReaderTunnelAction::Consumed => continue,
                            ReaderTunnelAction::BypassPhysical => {
                                let _ = passthrough_to_adapter.push(packet);
                                continue;
                            }
                        }
                    } else {
                        // No relay attached: pass through untouched to avoid blackholing.
                        let _ = passthrough_to_adapter.push(packet);
                        if let Some(stats) = worker_stats.get(worker_id) {
                            stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                            stats
                                .bytes_bypassed
                                .fetch_add(packet_len, Ordering::Relaxed);
                        }
                    }
                } else {
                    // Non-TCP/UDP packet - passthrough
                    let _ = passthrough_to_adapter.push(packet);
                }
            } else {
                // Inbound - passthrough to MSTCP.
                //
                // No double counting with `bytes_rx`: relayed game packets
                // arrive encapsulated, addressed to SwiftTunnel's own relay
                // socket (not a tunnel-process port), and the decapsulated
                // packets are injected to MSTCP by `run_v3_inbound_receiver`
                // without re-entering this reader. So a tunnel-process port
                // match here can only be direct (non-relayed) game traffic,
                // such as TCP without Route Assist.
                if packet_is_tunnel_process_flow(data, &snapshot, FlowAccountingDirection::Inbound)
                {
                    throughput.add_direct_rx(data.len() as u64);
                }
                let _ = passthrough_to_mstcp.push(packet);
            }
        }

        // Send passthrough packets
        adapter_sends.forward(
            "network adapter",
            passthrough_to_adapter.get_packet_number(),
            stop_flag.load(Ordering::Acquire),
            || {
                b.driver
                    .send_packets_to_adapter::<BATCH_SIZE>(&passthrough_to_adapter)
            },
        )?;
        mstcp_sends.forward(
            "Windows network stack",
            passthrough_to_mstcp.get_packet_number(),
            stop_flag.load(Ordering::Acquire),
            || {
                b.driver
                    .send_packets_to_mstcp::<BATCH_SIZE>(&passthrough_to_mstcp)
            },
        )?;
    }

    // Cleanup is handled by `impl Drop for ReaderBindings` when `bindings`
    // goes out of scope here (or earlier via `bindings = None` on rebind).

    log::info!("Packet reader stopped");
    Ok(())
}

/// Packet-event wait for the reader. Idle waits stay long so a quiet adapter
/// costs nothing; held cloud-game packets need a quick replay pass.
fn reader_wait_timeout_ms(has_held_packets: bool) -> u32 {
    if has_held_packets { 10 } else { 100 }
}

/// Driver bindings can settle after a worker opens its own handle. Retry a
/// failed initial enumeration or a missing selected adapter once per worker.
/// Never reuse another driver's handle or substitute a different adapter.
#[cfg(test)]
struct WorkerAdapterSnapshot<T> {
    entries: Vec<T>,
    refreshed: bool,
}

#[cfg(test)]
impl<T> WorkerAdapterSnapshot<T> {
    fn new(mut read: impl FnMut() -> Result<Vec<T>, String>) -> Result<Self, String> {
        let (entries, refreshed) = match read() {
            Ok(entries) => (entries, false),
            Err(error) => {
                log::warn!("Packet worker adapter enumeration failed; retrying once: {error}");
                (read()?, true)
            }
        };
        Ok(Self { entries, refreshed })
    }

    fn select(
        &mut self,
        matches: impl Fn(&T) -> bool,
        refresh: impl FnOnce() -> Result<Vec<T>, String>,
        target: &str,
    ) -> Result<usize, String> {
        if let Some(index) = self.entries.iter().position(&matches) {
            return Ok(index);
        }
        if !self.refreshed {
            self.refreshed = true;
            log::warn!(
                "Packet worker adapter snapshot lacks the selected adapter; refreshing once"
            );
            self.entries = refresh()?;
            if let Some(index) = self.entries.iter().position(matches) {
                return Ok(index);
            }
        }
        Err(format!(
            "The packet worker cannot access the selected network adapter ({target}). Reconnect SwiftTunnel to refresh its adapter handles."
        ))
    }
}

/// Collect TCP source ports owned by tunnel processes for API tunneling.
fn collect_tunnel_tcp_ports_for_api_tunneling(
    connections: &ahash::AHashMap<ConnectionKey, u32>,
    pid_names: &ahash::AHashMap<u32, String>,
    tunnel_apps: &ahash::AHashSet<String>,
) -> Vec<u16> {
    if tunnel_apps.is_empty() {
        return Vec::new();
    }

    let tunnel_pids: ahash::AHashSet<u32> = pid_names
        .iter()
        .filter_map(|(pid, name)| {
            let name_lower = name.to_lowercase();
            if process_name_matches_any_tunnel_app(&name_lower, tunnel_apps) {
                Some(*pid)
            } else {
                None
            }
        })
        .collect();

    if tunnel_pids.is_empty() {
        return Vec::new();
    }

    let ports: ahash::AHashSet<u16> = connections
        .iter()
        .filter_map(|(key, pid)| {
            if key.protocol == Protocol::Tcp && tunnel_pids.contains(pid) {
                Some(key.local_port)
            } else {
                None
            }
        })
        .collect();

    ports.into_iter().collect()
}

fn read_connection_owners() -> Result<ahash::AHashMap<ConnectionKey, u32>, (&'static str, u32)> {
    use windows::Win32::NetworkManagement::IpHelper::*;
    let mut connections = ahash::AHashMap::with_capacity(2048);
    read_owner_rows(
        |buffer, size| unsafe {
            GetExtendedTcpTable(buffer, size, false, 2, TCP_TABLE_OWNER_PID_ALL, 0)
        },
        |entry: MIB_TCPROW_OWNER_PID| {
            record_tcp_connection_owner(
                &mut connections,
                Ipv4Addr::from(entry.dwLocalAddr.to_ne_bytes()),
                u16::from_be(entry.dwLocalPort as u16),
                Ipv4Addr::from(entry.dwRemoteAddr.to_ne_bytes()),
                u16::from_be(entry.dwRemotePort as u16),
                entry.dwOwningPid,
            );
        },
    )
    .map_err(|code| ("TCP", code))?;
    read_owner_rows(
        |buffer, size| unsafe {
            GetExtendedUdpTable(buffer, size, false, 2, UDP_TABLE_OWNER_PID, 0)
        },
        |entry: MIB_UDPROW_OWNER_PID| {
            connections.insert(
                ConnectionKey::new(
                    Ipv4Addr::from(entry.dwLocalAddr.to_ne_bytes()),
                    u16::from_be(entry.dwLocalPort as u16),
                    Protocol::Udp,
                ),
                entry.dwOwningPid,
            );
        },
    )
    .map_err(|code| ("UDP", code))?;
    Ok(connections)
}

fn record_tcp_connection_owner(
    connections: &mut ahash::AHashMap<ConnectionKey, u32>,
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    pid: u32,
) {
    connections.insert(
        ConnectionKey::tcp(local_ip, local_port, remote_ip, remote_port),
        pid,
    );
}

#[cfg(target_os = "windows")]
fn tcp_row_owner_for_flow(
    entry: &windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID,
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    (entry.dwOwningPid != 0
        && Ipv4Addr::from(entry.dwLocalAddr.to_ne_bytes()) == local_ip
        && u16::from_be(entry.dwLocalPort as u16) == local_port
        && Ipv4Addr::from(entry.dwRemoteAddr.to_ne_bytes()) == remote_ip
        && u16::from_be(entry.dwRemotePort as u16) == remote_port)
        .then_some(entry.dwOwningPid)
}

#[cfg(target_os = "windows")]
fn lookup_tcp_owner_pid(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::*;

    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            2,
            TCP_TABLE_CLASS(TCP_TABLE_OWNER_PID_ALL.0),
            0,
        );
        if size == 0 {
            return None;
        }

        let mut buffer = vec![0u8; size as usize];
        if GetExtendedTcpTable(
            Some(buffer.as_mut_ptr() as *mut _),
            &mut size,
            false,
            2,
            TCP_TABLE_CLASS(TCP_TABLE_OWNER_PID_ALL.0),
            0,
        ) != 0
        {
            return None;
        }

        let header_size = std::mem::size_of::<u32>();
        if buffer.len() < header_size {
            return None;
        }

        let num_entries = std::ptr::read_unaligned(buffer.as_ptr() as *const u32);
        let entry_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let safe_entries = bounded_ip_helper_entries(buffer.len(), num_entries, entry_size);
        let entry_base = buffer.as_ptr().add(header_size);

        for i in 0..safe_entries {
            let entry = std::ptr::read_unaligned(
                entry_base.add(i * entry_size) as *const MIB_TCPROW_OWNER_PID
            );
            if let Some(pid) =
                tcp_row_owner_for_flow(&entry, local_ip, local_port, remote_ip, remote_port)
            {
                return Some(pid);
            }
        }
    }

    None
}

#[cfg(not(target_os = "windows"))]
fn lookup_tcp_owner_pid(
    _local_ip: Ipv4Addr,
    _local_port: u16,
    _remote_ip: Ipv4Addr,
    _remote_port: u16,
) -> Option<u32> {
    None
}

fn tcp_packet_remote_endpoint(data: &[u8]) -> Option<(Ipv4Addr, u16)> {
    let ip_start = parse_ipv4_header_offset(data)?;
    if *data.get(ip_start + 9)? != 6 {
        return None;
    }
    let ihl = ((*data.get(ip_start)? & 0xf) as usize) * 4;
    if ihl < 20 {
        return None;
    }
    let remote_ip =
        Ipv4Addr::from(<[u8; 4]>::try_from(data.get(ip_start + 16..ip_start + 20)?).ok()?);
    let remote_port = u16::from_be_bytes(
        <[u8; 2]>::try_from(data.get(ip_start + ihl + 2..ip_start + ihl + 4)?).ok()?,
    );
    Some((remote_ip, remote_port))
}

#[cfg(target_os = "windows")]
fn lookup_process_name_by_pid(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows::Win32::System::ProcessStatus::K32GetProcessImageFileNameW;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        if handle.is_invalid() {
            return None;
        }

        let mut buffer = vec![0u16; 512];
        let mut len = K32GetProcessImageFileNameW(handle, &mut buffer);
        if len == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER {
            buffer.resize(32768, 0);
            len = K32GetProcessImageFileNameW(handle, &mut buffer);
        }
        let _ = CloseHandle(handle);

        if len == 0 {
            return None;
        }

        let path = String::from_utf16_lossy(&buffer[..len as usize]);
        path.rsplit('\\').next().map(|name| name.to_string())
    }
}

#[cfg(not(target_os = "windows"))]
fn lookup_process_name_by_pid(_pid: u32) -> Option<String> {
    None
}

/// Resolve current owners once per PID without retaining names across samples.
/// A reused PID must not inherit the previous process's tunnel membership.
fn collect_connection_pid_names(
    connections: &ahash::AHashMap<ConnectionKey, u32>,
    mut lookup: impl FnMut(u32) -> Option<String>,
) -> ahash::AHashMap<u32, String> {
    let mut attempted = ahash::AHashSet::new();
    let mut names = ahash::AHashMap::new();
    for &pid in connections.values() {
        if attempted.insert(pid) {
            if let Some(name) = lookup(pid) {
                names.insert(pid, name);
            }
        }
    }
    names
}

/// Cache refresher thread - single writer
///
/// OPTIMIZATION: Event-driven refresh instead of polling
/// - Sleeps for 2 seconds normally (was 20ms = 50x reduction)
/// - Uses a short cadence while API tunneling is active and a tunnel process is present
/// - Wakes immediately when ETW detects game process (via refresh_now flag)
/// - Full process scan is time-based instead of iteration-based
fn run_cache_refresher(
    cache: Arc<LockFreeProcessCache>,
    stop_flag: Arc<AtomicBool>,
    refresh_now: Arc<AtomicBool>,
    refresh_condvar: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    api_tunneling_enabled: Arc<AtomicBool>,
    mut initial_refresh_done: Option<crossbeam_channel::Sender<()>>,
) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    log::info!(
        "Cache refresher started (event-driven, 2s fallback, {}ms API TCP fast path)",
        API_TUNNEL_TCP_FAST_REFRESH_MS
    );

    // Log tunnel apps at startup
    let tunnel_apps = cache.tunnel_apps();
    log::info!(
        "Cache refresher: tunnel_apps = {:?} ({} apps)",
        tunnel_apps.iter().take(5).collect::<Vec<_>>(),
        tunnel_apps.len()
    );

    if tunnel_apps.is_empty() {
        log::warn!("Cache refresher: WARNING - tunnel_apps is EMPTY! No traffic will be tunneled!");
    }

    let mut system = System::new();
    let mut refresh_count = 0u64;
    let mut first_run = true;
    let mut owner_read_failures = 0u64;
    let mut last_full_process_scan: Option<Instant> = None;

    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        // On first run, don't sleep - immediately refresh to populate cache
        if first_run {
            first_run = false;
            log::info!("Cache refresher: Performing initial refresh immediately");
        } else {
            // EVENT-DRIVEN REFRESH: Block on Condvar until ETW signals or 2s timeout
            // Zero CPU when idle, instant wakeup when game launches
            let tunnel_apps = cache.tunnel_apps();
            let api_tunneling_active = api_tunneling_enabled.load(Ordering::Relaxed);
            let has_tunnel_process = if api_tunneling_active {
                !cache.get_snapshot().tunnel_pids.is_empty()
            } else {
                false
            };
            let wait_timeout = if tunnel_apps.is_empty() {
                // No apps to tunnel - sleep longer (5s) since nothing to track
                Duration::from_secs(5)
            } else if api_tunneling_active && has_tunnel_process {
                Duration::from_millis(API_TUNNEL_TCP_FAST_REFRESH_MS)
            } else if api_tunneling_active {
                // API tunneling is enabled but the current snapshot has not
                // seen a tunnel PID yet. Poll a little faster so pre-existing
                // Roblox launches are discovered without waiting for ETW.
                Duration::from_millis(500)
            } else {
                // Normal: 2 second fallback
                Duration::from_secs(2)
            };

            let (lock, cvar) = &*refresh_condvar;
            if let Ok(signaled) = lock.lock() {
                // Wait until signaled or timeout
                let result = cvar.wait_timeout_while(signaled, wait_timeout, |s| {
                    !*s && !stop_flag.load(Ordering::Acquire)
                });
                if let Ok((mut guard, _)) = result {
                    *guard = false; // Reset signal
                }
            }

            // Check if ETW triggered (also reset the atomic flag)
            if refresh_now.swap(false, Ordering::AcqRel) {
                log::info!("Cache refresher: ETW triggered immediate refresh");
            }

            if stop_flag.load(Ordering::Acquire) {
                return;
            }
        }

        let owner_table_started_at = Instant::now();
        let connections = match read_connection_owners() {
            Ok(connections) => connections,
            Err((protocol, code)) => {
                owner_read_failures = owner_read_failures.saturating_add(1);
                if super::relay_support::log_counter_example(owner_read_failures) {
                    log::warn!(
                        "Connection owner refresh failed: protocol={protocol} os_code={code} consecutive_failures={owner_read_failures}; preserving the previous complete snapshot"
                    );
                }
                continue;
            }
        };
        if owner_read_failures != 0 {
            log::info!(
                "Connection owner refresh recovered after {owner_read_failures} failed round(s)"
            );
            owner_read_failures = 0;
        }
        let mut pid_names: ahash::AHashMap<u32, String> = ahash::AHashMap::with_capacity(512);

        // OPTIMIZATION: Keep full process scans time-based so the API TCP fast
        // cadence does not turn them into once-per-second whole-system scans.
        // ETW handles new game launches; this remains a fallback for processes
        // started before VPN connected and for PID/name cache repair.
        let api_tunneling_active = api_tunneling_enabled.load(Ordering::Relaxed);
        let has_tunnel_process = !cache.get_snapshot().tunnel_pids.is_empty();
        let full_process_scan_interval = if api_tunneling_active && has_tunnel_process {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(20)
        };
        let do_full_process_scan = last_full_process_scan
            .map(|last_scan| last_scan.elapsed() >= full_process_scan_interval)
            .unwrap_or(true);

        let tunnel_apps = cache.tunnel_apps();
        let mut tunnel_pids_found: Vec<(u32, String)> = Vec::new();

        if do_full_process_scan {
            last_full_process_scan = Some(Instant::now());

            // Full process scan - expensive, so it runs on a wall-clock interval.
            //
            // Only `name()` is read below, and sysinfo takes that from the
            // system process list it fetches anyway. PID reuse is handled by
            // sysinfo itself: an entry whose start time no longer matches is
            // rebuilt from scratch, name included. Asking for `exe` (this used
            // `with_exe(UpdateKind::Always)`) never refreshed the name; it only
            // added a cross-process `GetModuleFileNameExW` for every process on
            // the machine every 5 seconds while the player was in a game.
            system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::new(),
            );

            for pid in connections.values() {
                if !pid_names.contains_key(pid)
                    && let Some(process) = system.process(sysinfo::Pid::from_u32(*pid))
                {
                    pid_names.insert(*pid, process.name().to_string_lossy().into_owned());
                }
            }

            // Scan for tunnel apps
            for (_pid, process) in system.processes() {
                let name = process.name().to_string_lossy();
                let name_lower = name.to_lowercase();
                if process_name_matches_any_tunnel_app(&name_lower, tunnel_apps) {
                    let pid_u32 = _pid.as_u32();
                    let name_string = name.into_owned();
                    tunnel_pids_found.push((pid_u32, name_string.clone()));

                    if refresh_count < 10 {
                        log::info!(
                            "Cache refresher: Found tunnel app '{}' with PID {} (sysinfo)",
                            name_string,
                            pid_u32
                        );
                    }
                    pid_names.insert(pid_u32, name_string);
                }
            }
        } else {
            // sysinfo 0.32 queries SystemProcessInformation for the whole
            // machine even for ProcessesToUpdate::Some. At the 100ms cadence
            // that repeated enumeration competes with the game. Query only
            // each current owner's image through a fresh process handle.
            pid_names = collect_connection_pid_names(&connections, lookup_process_name_by_pid);
        }

        // Also log connections owned by tunnel apps
        if refresh_count < 10 && !tunnel_pids_found.is_empty() {
            for ((key, &pid), (_tunnel_pid, _name)) in connections.iter().flat_map(|c| {
                tunnel_pids_found
                    .iter()
                    .filter_map(move |tp| if *c.1 == tp.0 { Some((c, tp)) } else { None })
            }) {
                log::info!(
                    "Cache refresher: Tunnel app connection {}:{} ({:?}) owned by PID {}",
                    key.local_ip,
                    key.local_port,
                    key.protocol,
                    pid
                );
            }
        }

        // Update cache atomically. The snapshot precomputes tunnel-owned source ports
        // so readers don't need to linearly scan the connection map on a miss.
        if api_tunneling_enabled.load(Ordering::Relaxed) {
            let explicit_tcp_ports =
                collect_tunnel_tcp_ports_for_api_tunneling(&connections, &pid_names, tunnel_apps);
            cache.update_observed_connections(
                connections,
                pid_names,
                &explicit_tcp_ports,
                Some(Duration::from_secs(API_TUNNEL_TCP_PORT_RETENTION_SECS)),
                owner_table_started_at,
            );
        } else {
            cache.update_observed_connections(
                connections,
                pid_names,
                &[],
                None,
                owner_table_started_at,
            );
        }

        if let Some(done) = initial_refresh_done.take() {
            let _ = done.send(());
        }

        // Log tunnel app detection periodically
        refresh_count += 1;
        if refresh_count.is_multiple_of(100) {
            let snap = cache.get_snapshot();

            // Count connections for tunnel PIDs
            let tunnel_connections: Vec<_> = snap
                .connections
                .iter()
                .filter(|(_, pid)| snap.tunnel_pids.contains(pid))
                .collect();

            if !tunnel_pids_found.is_empty() || !tunnel_connections.is_empty() {
                log::debug!(
                    "Cache #{}: {} tunnel PIDs found: {:?}, {} tunnel connections",
                    refresh_count,
                    tunnel_pids_found.len(),
                    tunnel_pids_found
                        .iter()
                        .map(|(_, n)| n.as_str())
                        .collect::<Vec<_>>(),
                    tunnel_connections.len()
                );
            }

            log::debug!(
                "Cache refresh #{}: {} connections, {} PIDs, tunnel_apps: {:?}",
                refresh_count,
                snap.connections.len(),
                snap.pid_names.len(),
                tunnel_apps.iter().collect::<Vec<_>>()
            );
        }
    }

    log::info!("Cache refresher stopped");
}

/// Get adapter friendly name
fn choose_adapter_operational_name(
    addresses_alias: Option<String>,
    legacy_description: Option<String>,
    ndisapi_name: Option<String>,
) -> String {
    [addresses_alias, legacy_description, ndisapi_name]
        .into_iter()
        .flatten()
        .map(|name| name.trim().to_string())
        .find(|name| !name.is_empty())
        .unwrap_or_default()
}

fn get_adapter_friendly_name(internal_name: &str) -> Option<String> {
    let guid = ParallelInterceptor::extract_guid_ascii_lowercase(internal_name)?;

    unsafe {
        let mut buf_len: u32 = 0;
        let _ = GetAdaptersInfo(None, &mut buf_len);

        if buf_len == 0 {
            return None;
        }

        let mut buffer = ip_helper_storage::<IP_ADAPTER_INFO>(buf_len);
        let adapter_info_ptr = buffer.as_mut_ptr() as *mut IP_ADAPTER_INFO;

        if GetAdaptersInfo(Some(adapter_info_ptr), &mut buf_len) != 0 {
            return None;
        }

        let mut current = adapter_info_ptr;
        while !current.is_null() {
            let adapter = &*current;

            let adapter_name_bytes: Vec<u8> = adapter
                .AdapterName
                .iter()
                .take_while(|&&b| b != 0)
                .map(|&b| b as u8)
                .collect();
            let adapter_guid = String::from_utf8_lossy(&adapter_name_bytes);

            if adapter_guid.to_lowercase().contains(&guid.to_lowercase()) {
                let desc_bytes: Vec<u8> = adapter
                    .Description
                    .iter()
                    .take_while(|&&b| b != 0)
                    .map(|&b| b as u8)
                    .collect();
                return Some(String::from_utf8_lossy(&desc_bytes).to_string());
            }

            current = adapter.Next;
        }
    }

    None
}

/// Get adapter friendly name using GetAdaptersAddresses (newer, more comprehensive API)
///
/// This fallback function uses the modern GetAdaptersAddresses API which can find
/// all adapters including Wintun TUN adapters that GetAdaptersInfo might miss.
fn get_adapter_friendly_name_v2(internal_name: &str) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let guid = ParallelInterceptor::extract_guid_ascii_lowercase(internal_name)?;

    let buffer = match query_adapters_addresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_PREFIX) {
        Ok(Some(buf)) => buf,
        Ok(None) => return None,
        Err(result) => {
            log::debug!("GetAdaptersAddresses failed with error: {}", result);
            return None;
        }
    };

    unsafe {
        let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let adapter = &*current;

            if !adapter.AdapterName.0.is_null() {
                let adapter_name = std::ffi::CStr::from_ptr(adapter.AdapterName.0 as *const i8);
                if let Ok(name_str) = adapter_name.to_str() {
                    let adapter_guid = name_str
                        .trim_matches(|c| c == '{' || c == '}')
                        .to_lowercase();

                    if adapter_guid == guid && !adapter.FriendlyName.0.is_null() {
                        let friendly_name = pwstr_to_string(adapter.FriendlyName);
                        log::debug!(
                            "get_adapter_friendly_name_v2: Found '{}' for GUID {}",
                            friendly_name,
                            guid
                        );
                        return Some(friendly_name);
                    }
                }
            }

            current = adapter.Next;
        }
    }

    None
}

/// Check if an adapter's internal name matches a given LUID
///
/// Uses GetAdaptersAddresses to map the LUID to an adapter GUID, then checks
/// if the internal_name contains that GUID. This provides reliable adapter
/// identification even when friendly name lookup fails.
fn check_adapter_matches_luid(internal_name: &str, target_luid: u64) -> bool {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    if target_luid == 0 {
        return false;
    }

    let Some(internal_guid) = ParallelInterceptor::extract_guid_ascii_lowercase(internal_name)
    else {
        return false;
    };

    let Ok(Some(buffer)) = query_adapters_addresses(AF_UNSPEC.0 as u32, GAA_FLAG_INCLUDE_PREFIX)
    else {
        return false;
    };

    unsafe {
        let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let adapter = &*current;

            // Check if LUID matches
            // The Luid field is a NET_LUID_LH which contains Value as u64
            let adapter_luid = adapter.Luid.Value;

            if adapter_luid == target_luid {
                // Found adapter with matching LUID - check if GUID matches
                if !adapter.AdapterName.0.is_null() {
                    let adapter_name = std::ffi::CStr::from_ptr(adapter.AdapterName.0 as *const i8);
                    if let Ok(name_str) = adapter_name.to_str() {
                        let adapter_guid = name_str
                            .trim_matches(|c| c == '{' || c == '}')
                            .to_lowercase();

                        if adapter_guid == internal_guid {
                            log::debug!(
                                "check_adapter_matches_luid: LUID {} matches adapter GUID {}",
                                target_luid,
                                adapter_guid
                            );
                            return true;
                        }
                    }
                }
            }

            current = adapter.Next;
        }
    }

    false
}

mod checksum;
mod inbound;
mod routing;
use checksum::*;
use inbound::*;
use routing::*;

// These tests assert on compile-time constants on purpose: they are guards
// that fail the build if someone edits a constant that other code depends on.
#[allow(clippy::assertions_on_constants)]
#[cfg(test)]
mod tests;
