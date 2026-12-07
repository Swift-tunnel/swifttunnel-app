//! Background Tokio runtime, typed command channel, and lock-free UI snapshot store.
//!
//! All network I/O, VPN lifecycle operations, driver probes, Roblox config writes,
//! and Windows optimizations execute on the background runtime so the GPUI render
//! thread never blocks.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use log::{error, info, warn};
use parking_lot::RwLock;
use swifttunnel_core::auth::{AuthManager, AuthState};
use swifttunnel_core::autostart::{RUN_VALUE_APP, sync_run_on_startup};
use swifttunnel_core::fps_monitor::FpsMonitor;
use swifttunnel_core::nvidia_profile;
use swifttunnel_core::optimizations;
use swifttunnel_core::performance_monitor::PerformanceMonitor;
use swifttunnel_core::roblox_native_launch;
use swifttunnel_core::roblox_optimizer::RobloxOptimizer;
use swifttunnel_core::roblox_proxy::hosts;
use swifttunnel_core::settings::{AdapterBindingMode, AppSettings, load_settings, save_settings};
use swifttunnel_core::structs::{PerformanceMetrics, RobloxSettingsConfig};
use swifttunnel_core::vpn::connect_policy::{
    connect_candidates, current_binding_preference, regional_auto_scope,
};
use swifttunnel_core::vpn::connection::finish_pending_session_reports;
use swifttunnel_core::vpn::servers::{
    DynamicServerList, ServerListSource, fetch_server_list, load_server_list, measure_latency_icmp,
};
use swifttunnel_core::vpn::split_tunnel::{
    GamePreset, SplitTunnelDriver, get_tunnel_apps_for_presets,
};
use swifttunnel_core::vpn::{
    BindingPreflightInfo, ConnectionState, NetworkAdapterInfo, VpnConnection,
    list_network_adapters, preflight_binding, recover_ipv6_on_startup, recover_tso_on_startup,
    recover_tunnel_mode_on_startup, wfp_block,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::errors::{AppError, ErrorBanner};

/// Typed commands dispatched from GPUI views to the background runtime.
#[derive(Debug, Clone)]
pub enum BackendCommand {
    Connect,
    Disconnect,
    RefreshServers,
    SelectRegion(String),
    ToggleAutoRouting,
    ToggleCountryBan,
    ToggleApiTunneling,
    StartBrowserLogin,
    CancelBrowserLogin,
    SignOut,
    ApplyRobloxConfig(RobloxSettingsConfig),
    ResetRobloxDefaults,
    LaunchRoblox,
    EnableRobloxLargePages,
    ApplyNvidiaRobloxProfile,
    ApplyOptimization(String),
    RevertOptimization(String),
    ApplyRecommendedOptimizations,
    RevertAllOptimizations,
    InstallOrRepairDriver,
    RecoverNetworkState,
    RefreshDiagnostics,
    RelaunchAsAdmin,
    SetStartWithWindows(bool),
    SetAdapterBindingMode(AdapterBindingMode),
    SetPreferredAdapterGuid(Option<String>),
    ResetSettings,
    DismissError,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthStatus {
    #[default]
    SignedOut,
    AwaitingBrowser,
    SigningIn,
    SignedIn {
        email: String,
        user_id: String,
        is_tester: bool,
    },
    Banned {
        email: String,
        reason: Option<String>,
    },
}

impl AuthStatus {
    pub fn is_signed_in(&self) -> bool {
        matches!(self, Self::SignedIn { .. })
    }

    pub fn email(&self) -> Option<&str> {
        match self {
            Self::SignedIn { email, .. } | Self::Banned { email, .. } => Some(email.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum VpnStatus {
    #[default]
    Disconnected,
    Connecting(String),
    Connected {
        region: String,
        endpoint: String,
        assigned_ip: String,
        relay_status: Option<String>,
        split_tunnel_active: bool,
        tunneled_processes: Vec<String>,
        uptime_secs: u64,
    },
    Disconnecting,
    Error(String),
}

impl VpnStatus {
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Connecting(_) | Self::Disconnecting)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionEntry {
    pub id: String,
    pub name: String,
    pub description: String,
    pub country_code: String,
    pub server_count: usize,
    pub best_latency_ms: Option<u32>,
}

pub const THROUGHPUT_HISTORY_CAPACITY: usize = 60;

/// Complete immutable snapshot read by the GPUI thread on each frame update.
#[derive(Debug, Clone)]
pub struct BackendSnapshot {
    pub revision: u64,
    pub auth: AuthStatus,
    pub vpn: VpnStatus,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub throughput_history: Vec<(u64, u64)>,
    pub live_ping_ms: Option<u32>,
    pub ping_p50_ms: Option<u32>,
    pub ping_loss_pct: f32,
    pub regions: Vec<RegionEntry>,
    pub server_list_source: String,
    pub servers_loading: bool,
    pub selected_region: String,
    pub auto_routing_enabled: bool,
    pub enable_country_ban: bool,
    pub enable_api_tunneling: bool,
    pub run_on_startup: bool,
    pub adapter_binding_mode: AdapterBindingMode,
    pub preferred_physical_adapter_guid: Option<String>,
    pub roblox_config: RobloxSettingsConfig,
    pub roblox_installed: bool,
    pub roblox_running: bool,
    pub roblox_fps: u32,
    pub roblox_cpu_pct: f32,
    pub roblox_ram_mb: f64,
    pub ram_total_mb: f64,
    pub active_optimizations: Vec<String>,
    pub busy_optimization: Option<String>,
    pub is_admin: bool,
    pub driver_available: bool,
    pub driver_repair_in_progress: bool,
    pub large_pages_ram_ok: bool,
    pub large_pages_active: bool,
    pub large_pages_granted: bool,
    pub nvidia_available: bool,
    pub nvidia_profile_applied: bool,
    pub adapters: Vec<NetworkAdapterInfo>,
    pub preflight: Option<BindingPreflightInfo>,
    pub preflight_error: Option<String>,
    pub recovery_in_progress: bool,
    pub last_recovery_message: Option<String>,
    pub error: Option<ErrorBanner>,
    pub notice: Option<String>,
    pub notice_set_at: Option<Instant>,
}

impl Default for BackendSnapshot {
    fn default() -> Self {
        Self {
            revision: 0,
            auth: AuthStatus::SignedOut,
            vpn: VpnStatus::Disconnected,
            upload_bps: 0,
            download_bps: 0,
            throughput_history: Vec::with_capacity(THROUGHPUT_HISTORY_CAPACITY),
            live_ping_ms: None,
            ping_p50_ms: None,
            ping_loss_pct: 0.0,
            regions: Vec::new(),
            server_list_source: "Loading".to_string(),
            servers_loading: true,
            selected_region: "singapore".to_string(),
            auto_routing_enabled: true,
            enable_country_ban: false,
            enable_api_tunneling: false,
            run_on_startup: false,
            adapter_binding_mode: AdapterBindingMode::Manual,
            preferred_physical_adapter_guid: None,
            roblox_config: RobloxSettingsConfig::default(),
            roblox_installed: false,
            roblox_running: false,
            roblox_fps: 0,
            roblox_cpu_pct: 0.0,
            roblox_ram_mb: 0.0,
            ram_total_mb: 0.0,
            active_optimizations: Vec::new(),
            busy_optimization: None,
            is_admin: false,
            driver_available: false,
            driver_repair_in_progress: false,
            large_pages_ram_ok: false,
            large_pages_active: false,
            large_pages_granted: false,
            nvidia_available: false,
            nvidia_profile_applied: false,
            adapters: Vec::new(),
            preflight: None,
            preflight_error: None,
            recovery_in_progress: false,
            last_recovery_message: None,
            error: None,
            notice: None,
            notice_set_at: None,
        }
    }
}

/// Recommended universally-safe optimization IDs (excludes personal trade-offs:
/// `windows_key_disable`, `vbs_disable`, and `notifications_disable`).
pub const RECOMMENDED_OPTIMIZATION_IDS: &[&str] = &[
    "windowed_games_optimizations_enable",
    "game_bar_dvr_disable",
    "game_mode_enable",
    "hags_enable",
    "foreground_boost_priority",
    "graphics_perf_svc_disable",
    "sysmain_pause",
    "diagtrack_disable",
    "power_throttling_disable",
    "core_parking_disable",
    "background_apps_disable",
    "global_timer_resolution_default",
    "afd_fast_datagram_buffers",
    "mouse_acceleration_disable",
    "sticky_keys_disable",
];

/// Handle held by GPUI views to send commands and read snapshots without blocking.
#[derive(Clone)]
pub struct BackendHandle {
    tx: mpsc::UnboundedSender<BackendCommand>,
    snapshot: Arc<RwLock<BackendSnapshot>>,
    worker_join: Arc<parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl BackendHandle {
    /// Start the dedicated Tokio worker thread and return a non-blocking handle.
    pub fn spawn() -> Self {
        let (tx, rx) = mpsc::unbounded_channel::<BackendCommand>();
        let snapshot = Arc::new(RwLock::new(BackendSnapshot::default()));
        let snapshot_bg = Arc::clone(&snapshot);

        let spawn_result = std::thread::Builder::new()
            .name("swifttunnel-backend".to_string())
            .spawn(move || {
                match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(run_backend_loop(rx, snapshot_bg)),
                    Err(err) => {
                        error!("Failed to initialize Tokio runtime: {err}");
                        update_snapshot(&snapshot_bg, |s| {
                            s.error = Some(
                                AppError::Other(format!(
                                    "Background runtime could not start: {err}"
                                ))
                                .to_banner(),
                            );
                        });
                    }
                }
            });

        let worker_join = match spawn_result {
            Ok(handle) => Some(handle),
            Err(err) => {
                error!("Failed to spawn backend thread: {err}");
                update_snapshot(&snapshot, |s| {
                    s.error = Some(
                        AppError::Other(format!("Could not start backend worker thread: {err}"))
                            .to_banner(),
                    );
                });
                None
            }
        };

        Self {
            tx,
            snapshot,
            worker_join: Arc::new(parking_lot::Mutex::new(worker_join)),
        }
    }

    pub fn send(&self, cmd: BackendCommand) {
        if let Err(err) = self.tx.send(cmd) {
            warn!("Backend command channel closed: {err}");
        }
    }

    /// Request graceful shutdown and wait for the backend thread to disconnect
    /// any active VPN tunnel and restore the NIC before process exit.
    pub fn shutdown_and_join(&self) {
        let _ = self.tx.send(BackendCommand::Shutdown);
        if let Some(handle) = self.worker_join.lock().take() {
            let _ = handle.join();
        }
    }

    pub fn revision(&self) -> u64 {
        self.snapshot.read().revision
    }

    pub fn snapshot(&self) -> BackendSnapshot {
        self.snapshot.read().clone()
    }
}

fn update_snapshot(lock: &Arc<RwLock<BackendSnapshot>>, mutate: impl FnOnce(&mut BackendSnapshot)) {
    let mut guard = lock.write();
    let prev_notice = guard.notice.clone();
    mutate(&mut guard);
    if guard.notice != prev_notice {
        guard.notice_set_at = guard.notice.as_ref().map(|_| Instant::now());
    }
    guard.revision = guard.revision.wrapping_add(1);
}

fn auth_status_from_state(state: AuthState) -> AuthStatus {
    match state {
        AuthState::LoggedOut | AuthState::Error(_) => AuthStatus::SignedOut,
        AuthState::AwaitingOAuthCallback(_) => AuthStatus::AwaitingBrowser,
        AuthState::LoggingIn => AuthStatus::SigningIn,
        AuthState::LoggedIn(session) => AuthStatus::SignedIn {
            email: session.user.email,
            user_id: session.user.id,
            is_tester: session.user.is_tester,
        },
        AuthState::Banned(session) => AuthStatus::Banned {
            email: session.user.email,
            reason: session.user.banned_reason,
        },
    }
}

fn vpn_status_from_state(state: &ConnectionState) -> VpnStatus {
    match state {
        ConnectionState::Disconnected => VpnStatus::Disconnected,
        ConnectionState::FetchingConfig => {
            VpnStatus::Connecting("Resolving relay endpoint...".to_string())
        }
        ConnectionState::ConfiguringSplitTunnel => {
            VpnStatus::Connecting("Configuring split tunnel...".to_string())
        }
        ConnectionState::Connected {
            since,
            server_region,
            server_endpoint,
            assigned_ip,
            split_tunnel_active,
            tunneled_processes,
            relay_status,
            ..
        } => VpnStatus::Connected {
            region: server_region.clone(),
            endpoint: server_endpoint.clone(),
            assigned_ip: assigned_ip.clone(),
            relay_status: relay_status.clone(),
            split_tunnel_active: *split_tunnel_active,
            tunneled_processes: tunneled_processes.clone(),
            uptime_secs: since.elapsed().as_secs(),
        },
        ConnectionState::Disconnecting => VpnStatus::Disconnecting,
        ConnectionState::Error(msg) => VpnStatus::Error(msg.clone()),
    }
}

fn region_entries_from_list(list: &DynamicServerList) -> Vec<RegionEntry> {
    list.regions()
        .iter()
        .map(|region| {
            let servers = list.servers_in_region(&region.id);
            let best_latency_ms = servers
                .iter()
                .filter_map(|srv| list.get_display_latency(&srv.region))
                .min();
            RegionEntry {
                id: region.id.clone(),
                name: region.name.clone(),
                description: region.description.clone(),
                country_code: region.country_code.clone(),
                server_count: servers.len(),
                best_latency_ms,
            }
        })
        .collect()
}

fn apply_settings_to_snapshot(snapshot: &mut BackendSnapshot, settings: &AppSettings) {
    snapshot.selected_region = settings.selected_region.clone();
    snapshot.auto_routing_enabled = settings.auto_routing_enabled;
    snapshot.enable_country_ban = settings.enable_country_ban;
    snapshot.enable_api_tunneling = settings.enable_api_tunneling;
    snapshot.run_on_startup = settings.run_on_startup;
    snapshot.adapter_binding_mode = settings.adapter_binding_mode;
    snapshot.preferred_physical_adapter_guid = settings.preferred_physical_adapter_guid.clone();
    snapshot.roblox_config = settings.config.roblox_settings.clone();
}

struct BackendState {
    settings: AppSettings,
    auth: Option<Arc<AsyncMutex<AuthManager>>>,
    vpn: VpnConnection,
    server_list: Arc<RwLock<DynamicServerList>>,
    roblox_optimizer: RobloxOptimizer,
    perf_monitor: PerformanceMonitor,
    fps_monitor: FpsMonitor,
    last_tx_bytes: u64,
    last_rx_bytes: u64,
    last_sample_at: Option<Instant>,
    startup_recovery_done: tokio::sync::watch::Receiver<bool>,
}

async fn run_backend_loop(
    mut rx: mpsc::UnboundedReceiver<BackendCommand>,
    snapshot: Arc<RwLock<BackendSnapshot>>,
) {
    let mut settings = load_settings();
    let is_admin = swifttunnel_core::is_administrator();
    let active_opts = optimizations::active_ids().unwrap_or_default();
    let roblox_optimizer = RobloxOptimizer::new();
    let roblox_installed = roblox_optimizer.is_roblox_installed();
    let large_pages_ram_ok = roblox_native_launch::system_has_large_page_ram_headroom();
    let large_pages_active = roblox_native_launch::process_has_lock_memory_privilege();
    let startup_binding_pref = current_binding_preference(&mut settings).ok().flatten();

    let (auth, auth_init_err) = match AuthManager::new() {
        Ok(mgr) => (Some(Arc::new(AsyncMutex::new(mgr))), None),
        Err(err) => (None, Some(AppError::from(err))),
    };

    let initial_auth = match &auth {
        Some(mgr) => auth_status_from_state(mgr.lock().await.get_state()),
        None => AuthStatus::SignedOut,
    };

    let mut vpn = VpnConnection::new();
    if let Some(auth_arc) = &auth {
        vpn.set_auth_manager(Arc::clone(auth_arc));
    }

    let fps_monitor = FpsMonitor::new();
    fps_monitor.set_enabled(true);

    let (recovery_tx, recovery_rx) = tokio::sync::watch::channel(false);

    update_snapshot(&snapshot, |s| {
        apply_settings_to_snapshot(s, &settings);
        s.auth = initial_auth;
        s.is_admin = is_admin;
        s.active_optimizations = active_opts;
        s.roblox_installed = roblox_installed;
        s.large_pages_ram_ok = large_pages_ram_ok;
        s.large_pages_active = large_pages_active;
        if let Some(err) = auth_init_err {
            s.error = Some(err.to_banner());
        }
    });

    // Startup stale-network recovery + driver/GPU probes on blocking pool so UI opens immediately.
    let recovery_snap = Arc::clone(&snapshot);
    tokio::task::spawn_blocking(move || {
        info!("Running startup stale-network recovery...");
        hosts::recover_stale();
        wfp_block::cleanup_stale();
        recover_tunnel_mode_on_startup();
        recover_tso_on_startup();
        recover_ipv6_on_startup();
        let driver_available = SplitTunnelDriver::is_available();
        let adapters = list_network_adapters().unwrap_or_default();
        let (preflight, preflight_error) = match preflight_binding(startup_binding_pref) {
            Ok(info) => (Some(info), None),
            Err(err) => (None, Some(err.to_string())),
        };
        let nv = nvidia_profile::inspect();
        update_snapshot(&recovery_snap, |s| {
            s.driver_available = driver_available;
            s.adapters = adapters;
            s.preflight = preflight;
            s.preflight_error = preflight_error;
            s.nvidia_available = nv.available && nv.writable;
        });
        let _ = recovery_tx.send(true);
        info!("Startup stale-network recovery completed");
    });

    // Proactive profile refresh if already signed in.
    if let Some(auth_arc) = &auth {
        let auth_clone = Arc::clone(auth_arc);
        let snap_clone = Arc::clone(&snapshot);
        tokio::spawn(async move {
            let mgr = auth_clone.lock().await;
            if let Err(err) = mgr.refresh_profile().await {
                warn!("Startup profile refresh failed: {err}");
            }
            let status = auth_status_from_state(mgr.get_state());
            update_snapshot(&snap_clone, |s| s.auth = status);
        });
    }

    let server_list = Arc::new(RwLock::new(DynamicServerList::new_empty()));

    // Initial server list load + ICMP latency probes.
    spawn_server_refresh(Arc::clone(&server_list), Arc::clone(&snapshot), false);

    let mut state = BackendState {
        settings,
        auth,
        vpn,
        server_list,
        roblox_optimizer,
        perf_monitor: PerformanceMonitor::new(),
        fps_monitor,
        last_tx_bytes: 0,
        last_rx_bytes: 0,
        last_sample_at: None,
        startup_recovery_done: recovery_rx,
    };

    let mut telemetry_tick = tokio::time::interval(Duration::from_secs(1));
    let mut oauth_tick = tokio::time::interval(Duration::from_millis(250));

    loop {
        tokio::select! {
            cmd = rx.recv() => {
                match cmd {
                    Some(BackendCommand::Shutdown) | None => {
                        info!("Backend shutting down cleanly...");
                        state.fps_monitor.set_enabled(false);
                        if state.vpn.state().await.is_connected() {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(6),
                                state.vpn.disconnect(),
                            ).await;
                        }
                        finish_pending_session_reports(Duration::from_secs(2)).await;
                        break;
                    }
                    Some(command) => {
                        handle_command(&mut state, &snapshot, command).await;
                    }
                }
            }
            _ = oauth_tick.tick() => {
                poll_oauth_if_awaiting(&state, &snapshot).await;
            }
            _ = telemetry_tick.tick() => {
                poll_telemetry(&mut state, &snapshot).await;
            }
        }
    }
}

async fn poll_oauth_if_awaiting(state: &BackendState, snapshot: &Arc<RwLock<BackendSnapshot>>) {
    let Some(auth_arc) = &state.auth else {
        return;
    };

    let callback = {
        let mgr = auth_arc.lock().await;
        if !matches!(mgr.get_state(), AuthState::AwaitingOAuthCallback(_)) {
            return;
        }
        mgr.poll_oauth_callback()
    };

    let Some(cb) = callback else {
        return;
    };

    update_snapshot(snapshot, |s| {
        s.auth = AuthStatus::SigningIn;
        s.notice = Some("Completing browser sign-in...".to_string());
    });

    let result = {
        let mgr = auth_arc.lock().await;
        mgr.complete_oauth_callback(&cb.token, &cb.state).await
    };

    let new_auth = {
        let mgr = auth_arc.lock().await;
        auth_status_from_state(mgr.get_state())
    };

    match result {
        Ok(()) => {
            update_snapshot(snapshot, |s| {
                s.auth = new_auth;
                s.error = None;
                s.notice = Some("Signed in successfully.".to_string());
            });
        }
        Err(err) => {
            let banner = AppError::from(err).to_banner();
            update_snapshot(snapshot, |s| {
                s.auth = new_auth;
                s.notice = None;
                s.error = Some(banner);
            });
        }
    }
}

async fn poll_telemetry(state: &mut BackendState, snapshot: &Arc<RwLock<BackendSnapshot>>) {
    if state.vpn.take_terminal_cleanup_request() {
        state.vpn.cleanup_after_terminal_error().await;
    }

    let conn_state = state.vpn.state().await;
    let vpn_status = vpn_status_from_state(&conn_state);

    let (upload_bps, download_bps) = if let Some(stats) = state.vpn.get_throughput_stats() {
        let tx = stats.get_bytes_tx();
        let rx = stats.get_bytes_rx();
        let now = Instant::now();
        let rates = match state.last_sample_at {
            Some(prev) => {
                let dt = now.saturating_duration_since(prev).as_secs_f64();
                if dt > 0.05 {
                    let up = (tx.saturating_sub(state.last_tx_bytes) as f64 / dt) as u64;
                    let down = (rx.saturating_sub(state.last_rx_bytes) as f64 / dt) as u64;
                    (up, down)
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        state.last_tx_bytes = tx;
        state.last_rx_bytes = rx;
        state.last_sample_at = Some(now);
        rates
    } else {
        state.last_tx_bytes = 0;
        state.last_rx_bytes = 0;
        state.last_sample_at = None;
        (0, 0)
    };

    let ping_snap = state.vpn.get_relay_ping_snapshot();
    let (live_ping_ms, ping_p50_ms, ping_loss_pct) = match ping_snap {
        Some(p) => (p.last_rtt_ms.or(p.p50_rtt_ms), p.p50_rtt_ms, p.loss_pct),
        None => (None, None, 0.0),
    };

    let mut perf = PerformanceMetrics::default();
    state.perf_monitor.update_metrics(&mut perf);
    let obs = state.fps_monitor.observe_process(perf.process_id);
    let roblox_fps = state.fps_monitor.sample_for_process(obs, true);

    update_snapshot(snapshot, |s| {
        s.vpn = vpn_status;
        s.upload_bps = upload_bps;
        s.download_bps = download_bps;
        if s.throughput_history.len() >= THROUGHPUT_HISTORY_CAPACITY {
            let overflow = s.throughput_history.len() + 1 - THROUGHPUT_HISTORY_CAPACITY;
            s.throughput_history.drain(0..overflow);
        }
        s.throughput_history.push((upload_bps, download_bps));
        s.live_ping_ms = live_ping_ms;
        s.ping_p50_ms = ping_p50_ms;
        s.ping_loss_pct = ping_loss_pct;
        s.roblox_running = perf.roblox_running;
        s.roblox_fps = roblox_fps;
        s.roblox_cpu_pct = perf.cpu_usage;
        s.roblox_ram_mb = perf.ram_usage;
        s.ram_total_mb = perf.ram_total;
        if s.notice_set_at
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(5))
        {
            s.notice = None;
            s.notice_set_at = None;
        }
    });
}

fn spawn_server_refresh(
    server_list: Arc<RwLock<DynamicServerList>>,
    snapshot: Arc<RwLock<BackendSnapshot>>,
    force_fetch: bool,
) {
    update_snapshot(&snapshot, |s| {
        s.servers_loading = true;
    });

    tokio::spawn(async move {
        let fetched = if force_fetch {
            fetch_server_list()
                .await
                .map(|resp| (resp.servers, resp.regions, ServerListSource::Api))
        } else {
            load_server_list().await
        };

        match fetched {
            Ok((servers, regions, source)) => {
                let probe_targets: Vec<(String, String, u16)> = servers
                    .iter()
                    .filter(|srv| srv.relay_available)
                    .map(|srv| {
                        (
                            srv.region.clone(),
                            srv.ip.clone(),
                            srv.effective_relay_port(),
                        )
                    })
                    .collect();

                let (entries, source_label) = {
                    let mut list = server_list.write();
                    let label = source.to_string();
                    list.update(servers, regions, source);
                    (region_entries_from_list(&list), label)
                };

                update_snapshot(&snapshot, |s| {
                    s.regions = entries;
                    s.server_list_source = source_label;
                    s.servers_loading = false;
                });

                // Probe relay ICMP latencies in parallel without blocking commands.
                let mut handles = Vec::with_capacity(probe_targets.len());
                for (region_id, ip, port) in probe_targets {
                    handles.push(tokio::task::spawn_blocking(move || {
                        let rtt = measure_latency_icmp(&ip);
                        (region_id, ip, port, rtt)
                    }));
                }

                for handle in handles {
                    if let Ok((region_id, ip, port, rtt)) = handle.await {
                        server_list
                            .write()
                            .set_endpoint_latency(&region_id, &ip, port, rtt);
                    }
                }

                let updated_entries = {
                    let list = server_list.read();
                    region_entries_from_list(&list)
                };
                update_snapshot(&snapshot, |s| {
                    s.regions = updated_entries;
                });
            }
            Err(err) => {
                warn!("Server list load failed: {err}");
                update_snapshot(&snapshot, |s| {
                    s.servers_loading = false;
                    s.server_list_source = "Unavailable".to_string();
                    s.error = Some(AppError::Other(err).to_banner());
                });
            }
        }
    });
}

fn persist_settings_or_report(settings: &AppSettings, snapshot: &Arc<RwLock<BackendSnapshot>>) {
    if let Err(err) = save_settings(settings) {
        update_snapshot(snapshot, |s| {
            s.error = Some(AppError::Io(err).to_banner());
        });
    }
}

async fn handle_command(
    state: &mut BackendState,
    snapshot: &Arc<RwLock<BackendSnapshot>>,
    command: BackendCommand,
) {
    match command {
        BackendCommand::DismissError => {
            update_snapshot(snapshot, |s| {
                s.error = None;
                s.notice = None;
            });
        }
        BackendCommand::StartBrowserLogin => {
            let Some(auth_arc) = &state.auth else {
                update_snapshot(snapshot, |s| {
                    s.error = Some(
                        AppError::Auth("Authentication service failed to initialize.".to_string())
                            .to_banner(),
                    );
                });
                return;
            };
            let result = {
                let mgr = auth_arc.lock().await;
                mgr.start_google_sign_in()
            };
            let status = {
                let mgr = auth_arc.lock().await;
                auth_status_from_state(mgr.get_state())
            };
            match result {
                Ok(_) => update_snapshot(snapshot, |s| {
                    s.auth = status;
                    s.error = None;
                    s.notice = Some(
                        "Browser opened. Finish signing in to return to SwiftTunnel.".to_string(),
                    );
                }),
                Err(err) => update_snapshot(snapshot, |s| {
                    s.auth = status;
                    s.error = Some(AppError::from(err).to_banner());
                }),
            }
        }
        BackendCommand::CancelBrowserLogin => {
            if let Some(auth_arc) = &state.auth {
                let mgr = auth_arc.lock().await;
                mgr.cancel_login();
                let status = auth_status_from_state(mgr.get_state());
                update_snapshot(snapshot, |s| {
                    s.auth = status;
                    s.notice = None;
                });
            }
        }
        BackendCommand::SignOut => {
            if state.vpn.state().await.is_connected() {
                let _ = state.vpn.disconnect_for_sign_out().await;
            }
            if let Some(auth_arc) = &state.auth {
                let res = auth_arc.lock().await.logout();
                let status = auth_status_from_state(auth_arc.lock().await.get_state());
                update_snapshot(snapshot, |s| {
                    s.auth = status;
                    s.vpn = VpnStatus::Disconnected;
                    if let Err(err) = res {
                        s.error = Some(AppError::from(err).to_banner());
                    } else {
                        s.notice = Some("Signed out.".to_string());
                    }
                });
            }
        }
        BackendCommand::RefreshServers => {
            spawn_server_refresh(Arc::clone(&state.server_list), Arc::clone(snapshot), true);
        }
        BackendCommand::SelectRegion(region_id) => {
            state.settings.selected_region = region_id;
            state.settings.auto_routing_enabled = false;
            state.settings.manual_relay = None;
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| apply_settings_to_snapshot(s, &state.settings));
        }
        BackendCommand::ToggleAutoRouting => {
            let next = !state.settings.auto_routing_enabled;
            state.settings.auto_routing_enabled = next;
            if next {
                state.settings.enable_country_ban = false;
                state.settings.enable_api_tunneling = false;
                state.settings.manual_relay = None;
            }
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| apply_settings_to_snapshot(s, &state.settings));
        }
        BackendCommand::ToggleCountryBan => {
            let next = !state.settings.enable_country_ban;
            state.settings.enable_country_ban = next;
            if next {
                state.settings.auto_routing_enabled = false;
            }
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| apply_settings_to_snapshot(s, &state.settings));
        }
        BackendCommand::ToggleApiTunneling => {
            let next = !state.settings.enable_api_tunneling;
            state.settings.enable_api_tunneling = next;
            if next {
                state.settings.auto_routing_enabled = false;
            }
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| apply_settings_to_snapshot(s, &state.settings));
        }
        BackendCommand::Connect => {
            handle_connect(state, snapshot).await;
        }
        BackendCommand::Disconnect => {
            update_snapshot(snapshot, |s| {
                s.vpn = VpnStatus::Disconnecting;
                s.error = None;
            });
            match state.vpn.disconnect().await {
                Ok(()) => {
                    let conn = state.vpn.state().await;
                    update_snapshot(snapshot, |s| {
                        s.vpn = vpn_status_from_state(&conn);
                        s.upload_bps = 0;
                        s.download_bps = 0;
                        s.live_ping_ms = None;
                        s.notice = Some("Tunnel disconnected.".to_string());
                    });
                }
                Err(err) => {
                    let banner = AppError::from(err).to_banner();
                    let conn = state.vpn.state().await;
                    update_snapshot(snapshot, |s| {
                        s.vpn = vpn_status_from_state(&conn);
                        s.error = Some(banner);
                    });
                }
            }
        }
        BackendCommand::ApplyRobloxConfig(cfg) => {
            state.settings.config.roblox_settings = cfg.clone();
            persist_settings_or_report(&state.settings, snapshot);
            let res = state.roblox_optimizer.apply_optimizations(&cfg);
            match res {
                Ok(warnings) => {
                    let msg = if warnings.is_empty() {
                        "Roblox configuration applied.".to_string()
                    } else {
                        format!(
                            "Roblox configuration applied with {} warning(s).",
                            warnings.len()
                        )
                    };
                    update_snapshot(snapshot, |s| {
                        apply_settings_to_snapshot(s, &state.settings);
                        s.error = None;
                        s.notice = Some(msg);
                    });
                }
                Err(err) => {
                    update_snapshot(snapshot, |s| {
                        apply_settings_to_snapshot(s, &state.settings);
                        s.error = Some(AppError::Other(err.to_string()).to_banner());
                    });
                }
            }
        }
        BackendCommand::ResetRobloxDefaults => {
            let report = state.roblox_optimizer.reset_client_to_default();
            state.settings.config.roblox_settings = RobloxSettingsConfig::default();
            persist_settings_or_report(&state.settings, snapshot);
            let msg = if report.failures.is_empty() {
                format!(
                    "Reset Roblox to defaults ({} flag file(s) cleared).",
                    report.flag_files_removed
                )
            } else {
                format!(
                    "Reset finished with {} locked file(s). Close Roblox and retry.",
                    report.failures.len()
                )
            };
            update_snapshot(snapshot, |s| {
                apply_settings_to_snapshot(s, &state.settings);
                if report.failures.is_empty() {
                    s.error = None;
                    s.notice = Some(msg);
                } else {
                    s.error = Some(AppError::Other(msg).to_banner());
                }
            });
        }
        BackendCommand::LaunchRoblox => {
            let launch_res = tokio::task::spawn_blocking(|| {
                let player = roblox_native_launch::official_player()?;
                roblox_native_launch::open_home(&player)
            })
            .await
            .map_err(|e| format!("Launch worker failed: {e}"))
            .and_then(|r| r);
            match launch_res {
                Ok(pid) => {
                    let large_pages = roblox_native_launch::system_has_large_page_ram_headroom()
                        && roblox_native_launch::process_has_lock_memory_privilege();
                    let msg = if large_pages {
                        format!("Launched Roblox (PID {pid}) with scoped 2 MiB Large Pages.")
                    } else {
                        format!("Launched Roblox (PID {pid}).")
                    };
                    update_snapshot(snapshot, |s| {
                        s.error = None;
                        s.notice = Some(msg);
                    });
                }
                Err(err) => {
                    update_snapshot(snapshot, |s| {
                        s.error = Some(AppError::Other(err).to_banner());
                    });
                }
            }
        }
        BackendCommand::EnableRobloxLargePages => {
            if !swifttunnel_core::is_administrator() {
                update_snapshot(snapshot, |s| {
                    s.error = Some(AppError::AdminRequired.to_banner());
                });
                return;
            }
            let res = tokio::task::spawn_blocking(
                roblox_native_launch::grant_lock_memory_privilege_for_current_user,
            )
            .await
            .map_err(|e| format!("Privilege grant failed: {e}"))
            .and_then(|r| r);
            match res {
                Ok(()) => update_snapshot(snapshot, |s| {
                    s.large_pages_granted = true;
                    s.error = None;
                    s.notice = Some(
                        "Granted SeLockMemoryPrivilege. Sign out or restart Windows once to activate 2 MiB Large Pages for Roblox."
                            .to_string(),
                    );
                }),
                Err(err) => update_snapshot(snapshot, |s| {
                    s.error = Some(AppError::Other(err).to_banner());
                }),
            }
        }
        BackendCommand::ApplyNvidiaRobloxProfile => {
            let res = tokio::task::spawn_blocking(|| {
                nvidia_profile::apply_recommended_roblox_profile(true)
            })
            .await
            .map_err(|e| format!("NVIDIA DRS worker failed: {e}"))
            .and_then(|r| r);
            match res {
                Ok(_) => update_snapshot(snapshot, |s| {
                    s.nvidia_profile_applied = true;
                    s.error = None;
                    s.notice = Some(
                        "Applied recommended NVIDIA DRS profile for RobloxPlayerBeta.exe (ThreadedOpt=Off, MaxPreRenderedFrames=2, PreferMaxPerf)."
                            .to_string(),
                    );
                }),
                Err(err) => update_snapshot(snapshot, |s| {
                    let banner = if err.to_ascii_lowercase().contains("administrator") {
                        AppError::AdminRequired.to_banner()
                    } else {
                        AppError::Other(err).to_banner()
                    };
                    s.error = Some(banner);
                }),
            }
        }
        BackendCommand::ApplyRecommendedOptimizations => {
            update_snapshot(snapshot, |s| {
                s.busy_optimization = Some("__all__".to_string());
                s.error = None;
            });
            let result = tokio::task::spawn_blocking(|| {
                let already_active: HashSet<String> = optimizations::active_ids()
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                let mut applied_count = 0usize;
                let mut needs_reboot = false;
                let mut admin_needed = false;
                let mut errors = Vec::new();
                for &id in RECOMMENDED_OPTIMIZATION_IDS {
                    if already_active.contains(id) {
                        continue;
                    }
                    match optimizations::apply(id) {
                        Ok(reboot) => {
                            applied_count += 1;
                            needs_reboot |= reboot;
                        }
                        Err(err) => {
                            if err.to_ascii_lowercase().contains("administrator required") {
                                admin_needed = true;
                            } else {
                                errors.push(format!("{id}: {err}"));
                            }
                        }
                    }
                }
                (applied_count, needs_reboot, admin_needed, errors)
            })
            .await;

            let active = optimizations::active_ids().unwrap_or_default();
            match result {
                Ok((applied_count, needs_reboot, admin_needed, errors)) => {
                    update_snapshot(snapshot, |s| {
                        s.active_optimizations = active;
                        s.busy_optimization = None;
                        if admin_needed {
                            s.error = Some(AppError::AdminRequired.to_banner());
                        } else if !errors.is_empty() {
                            s.error = Some(AppError::Other(errors.join("; ")).to_banner());
                        } else {
                            s.error = None;
                            let suffix = if needs_reboot {
                                " Restart Windows to apply kernel/GPU settings."
                            } else {
                                ""
                            };
                            s.notice = Some(if applied_count == 0 {
                                "All 15 recommended optimizations are already active.".to_string()
                            } else {
                                format!(
                                    "Applied {applied_count} recommended optimization(s).{suffix}"
                                )
                            });
                        }
                    });
                }
                Err(err) => update_snapshot(snapshot, |s| {
                    s.active_optimizations = active;
                    s.busy_optimization = None;
                    s.error = Some(AppError::Other(err.to_string()).to_banner());
                }),
            }
        }
        BackendCommand::InstallOrRepairDriver => {
            if !swifttunnel_core::is_administrator() {
                update_snapshot(snapshot, |s| {
                    s.error = Some(AppError::AdminRequired.to_banner());
                });
                return;
            }
            update_snapshot(snapshot, |s| {
                s.driver_repair_in_progress = true;
                s.error = None;
                s.notice = Some("Checking and repairing split-tunnel driver...".to_string());
            });
            let pref = current_binding_preference(&mut state.settings)
                .ok()
                .flatten();
            let diag = tokio::task::spawn_blocking(move || {
                let driver_available = SplitTunnelDriver::is_available();
                let adapters = list_network_adapters().unwrap_or_default();
                let preflight = preflight_binding(pref);
                (driver_available, adapters, preflight)
            })
            .await;
            match diag {
                Ok((driver_available, adapters, preflight)) => {
                    let (preflight_info, preflight_err) = match preflight {
                        Ok(p) => (Some(p), None),
                        Err(e) => (None, Some(e.to_string())),
                    };
                    update_snapshot(snapshot, |s| {
                        s.driver_repair_in_progress = false;
                        s.driver_available = driver_available;
                        s.adapters = adapters;
                        s.preflight = preflight_info;
                        s.preflight_error = preflight_err;
                        if driver_available {
                            s.error = None;
                            s.notice = Some("Split-tunnel driver (NDISRD) is ready.".to_string());
                        } else {
                            s.error = Some(AppError::DriverNotInstalled.to_banner());
                        }
                    });
                }
                Err(err) => update_snapshot(snapshot, |s| {
                    s.driver_repair_in_progress = false;
                    s.error = Some(AppError::Other(err.to_string()).to_banner());
                }),
            }
        }
        BackendCommand::RelaunchAsAdmin => {
            if state.vpn.state().await.is_connected() {
                let _ = state.vpn.disconnect().await;
            }
            match swifttunnel_core::single_client::relaunch_as_admin() {
                Ok(()) => {
                    info!("Elevated relaunch initiated; exiting unelevated instance.");
                    std::process::exit(0);
                }
                Err(err) => {
                    update_snapshot(snapshot, |s| {
                        s.error = Some(AppError::Other(err).to_banner());
                    });
                }
            }
        }
        BackendCommand::ApplyOptimization(id) => {
            update_snapshot(snapshot, |s| s.busy_optimization = Some(id.clone()));
            let id_for_task = id.clone();
            let outcome = tokio::task::spawn_blocking(move || optimizations::apply(&id_for_task))
                .await
                .map_err(|e| format!("Optimization worker failed: {e}"))
                .and_then(|r| r);
            let active = optimizations::active_ids().unwrap_or_default();
            match outcome {
                Ok(needs_reboot) => {
                    let msg = if needs_reboot {
                        "Optimization applied. Restart Windows to take full effect.".to_string()
                    } else {
                        "Optimization applied.".to_string()
                    };
                    update_snapshot(snapshot, |s| {
                        s.active_optimizations = active;
                        s.busy_optimization = None;
                        s.error = None;
                        s.notice = Some(msg);
                    });
                }
                Err(err) => {
                    let app_err = if err.to_ascii_lowercase().contains("administrator required") {
                        AppError::AdminRequired
                    } else {
                        AppError::Other(err)
                    };
                    update_snapshot(snapshot, |s| {
                        s.active_optimizations = active;
                        s.busy_optimization = None;
                        s.error = Some(app_err.to_banner());
                    });
                }
            }
        }
        BackendCommand::RevertOptimization(id) => {
            update_snapshot(snapshot, |s| s.busy_optimization = Some(id.clone()));
            let id_for_task = id.clone();
            let outcome = tokio::task::spawn_blocking(move || optimizations::revert(&id_for_task))
                .await
                .map_err(|e| format!("Optimization worker failed: {e}"))
                .and_then(|r| r);
            let active = optimizations::active_ids().unwrap_or_default();
            match outcome {
                Ok(needs_reboot) => {
                    let msg = if needs_reboot {
                        "Optimization reverted. Restart Windows to complete rollback.".to_string()
                    } else {
                        "Optimization reverted.".to_string()
                    };
                    update_snapshot(snapshot, |s| {
                        s.active_optimizations = active;
                        s.busy_optimization = None;
                        s.error = None;
                        s.notice = Some(msg);
                    });
                }
                Err(err) => {
                    let app_err = if err.to_ascii_lowercase().contains("administrator required") {
                        AppError::AdminRequired
                    } else {
                        AppError::Other(err)
                    };
                    update_snapshot(snapshot, |s| {
                        s.active_optimizations = active;
                        s.busy_optimization = None;
                        s.error = Some(app_err.to_banner());
                    });
                }
            }
        }
        BackendCommand::RevertAllOptimizations => {
            update_snapshot(snapshot, |s| {
                s.busy_optimization = Some("__all__".to_string());
            });
            let result = tokio::task::spawn_blocking(|| {
                let ids = optimizations::active_ids()?;
                let mut errors = Vec::new();
                for id in ids {
                    if let Err(err) = optimizations::revert(&id) {
                        errors.push(format!("{id}: {err}"));
                    }
                }
                if errors.is_empty() {
                    Ok(())
                } else {
                    Err(errors.join("; "))
                }
            })
            .await
            .map_err(|e| format!("Revert worker failed: {e}"))
            .and_then(|r| r);
            let active = optimizations::active_ids().unwrap_or_default();
            update_snapshot(snapshot, |s| {
                s.active_optimizations = active;
                s.busy_optimization = None;
                match result {
                    Ok(()) => {
                        s.error = None;
                        s.notice = Some("Reverted all active Windows optimizations.".to_string());
                    }
                    Err(err) => {
                        s.error = Some(AppError::Other(err).to_banner());
                    }
                }
            });
        }
        BackendCommand::RecoverNetworkState => {
            update_snapshot(snapshot, |s| {
                s.recovery_in_progress = true;
                s.error = None;
            });
            if state.vpn.state().await.is_connected() {
                let _ = state.vpn.disconnect().await;
            }
            let report = tokio::task::spawn_blocking(|| {
                hosts::recover_stale();
                wfp_block::cleanup_stale();
                recover_tunnel_mode_on_startup();
                recover_tso_on_startup();
                recover_ipv6_on_startup();
                let stale = SplitTunnelDriver::cleanup_stale_state_checked();
                let driver_available = SplitTunnelDriver::is_available();
                let adapters = list_network_adapters().unwrap_or_default();
                let preflight = preflight_binding(None);
                (stale, driver_available, adapters, preflight)
            })
            .await;

            match report {
                Ok((stale, driver_available, adapters, preflight)) => {
                    let (preflight_info, preflight_err) = match preflight {
                        Ok(p) => (Some(p), None),
                        Err(e) => (None, Some(e.to_string())),
                    };
                    let msg = if stale.errors.is_empty() && stale.driver_open_error.is_none() {
                        format!(
                            "Stale network state recovered cleanly ({} adapter(s) reset).",
                            stale.adapters_reset
                        )
                    } else if let Some(open_err) = &stale.driver_open_error {
                        format!("Recovery completed with driver warning: {open_err}")
                    } else {
                        format!(
                            "Recovery finished with {} partial item(s): {}",
                            stale.errors.len(),
                            stale.errors.join(", ")
                        )
                    };
                    update_snapshot(snapshot, |s| {
                        s.recovery_in_progress = false;
                        s.driver_available = driver_available;
                        s.adapters = adapters;
                        s.preflight = preflight_info;
                        s.preflight_error = preflight_err;
                        s.last_recovery_message = Some(msg.clone());
                        s.notice = Some(msg);
                    });
                }
                Err(err) => {
                    update_snapshot(snapshot, |s| {
                        s.recovery_in_progress = false;
                        s.error = Some(
                            AppError::Other(format!("Network recovery failed: {err}")).to_banner(),
                        );
                    });
                }
            }
        }
        BackendCommand::RefreshDiagnostics => {
            let pref = current_binding_preference(&mut state.settings)
                .ok()
                .flatten();
            let diag = tokio::task::spawn_blocking(move || {
                let is_admin = swifttunnel_core::is_administrator();
                let driver_available = SplitTunnelDriver::is_available();
                let adapters = list_network_adapters().unwrap_or_default();
                let preflight = preflight_binding(pref);
                (is_admin, driver_available, adapters, preflight)
            })
            .await;
            if let Ok((is_admin, driver_available, adapters, preflight)) = diag {
                let (preflight_info, preflight_err) = match preflight {
                    Ok(p) => (Some(p), None),
                    Err(e) => (None, Some(e.to_string())),
                };
                update_snapshot(snapshot, |s| {
                    s.is_admin = is_admin;
                    s.driver_available = driver_available;
                    s.adapters = adapters;
                    s.preflight = preflight_info;
                    s.preflight_error = preflight_err;
                    s.notice = Some("Diagnostics refreshed.".to_string());
                });
            }
        }
        BackendCommand::SetStartWithWindows(enabled) => {
            match sync_run_on_startup(RUN_VALUE_APP, enabled) {
                Ok(()) => {
                    state.settings.run_on_startup = enabled;
                    persist_settings_or_report(&state.settings, snapshot);
                    update_snapshot(snapshot, |s| {
                        apply_settings_to_snapshot(s, &state.settings);
                        s.error = None;
                    });
                }
                Err(err) => {
                    update_snapshot(snapshot, |s| {
                        s.error = Some(AppError::Other(err).to_banner());
                    });
                }
            }
        }
        BackendCommand::SetAdapterBindingMode(mode) => {
            state.settings.adapter_binding_mode = mode;
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| apply_settings_to_snapshot(s, &state.settings));
        }
        BackendCommand::SetPreferredAdapterGuid(guid) => {
            state.settings.preferred_physical_adapter_guid = guid;
            state.settings.sanitize_in_place();
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| apply_settings_to_snapshot(s, &state.settings));
        }
        BackendCommand::ResetSettings => {
            let defaults = AppSettings::default();
            let _ = sync_run_on_startup(RUN_VALUE_APP, defaults.run_on_startup);
            state.settings = defaults;
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| {
                apply_settings_to_snapshot(s, &state.settings);
                s.error = None;
                s.notice = Some("Settings reset to defaults.".to_string());
            });
        }
        BackendCommand::Shutdown => {}
    }
}

async fn handle_connect(state: &mut BackendState, snapshot: &Arc<RwLock<BackendSnapshot>>) {
    let current = state.vpn.state().await;
    if current.is_connected() {
        update_snapshot(snapshot, |s| {
            s.error = Some(AppError::AlreadyConnected.to_banner());
        });
        return;
    }

    if !swifttunnel_core::is_administrator() {
        update_snapshot(snapshot, |s| {
            s.error = Some(AppError::AdminRequired.to_banner());
        });
        return;
    }

    if !SplitTunnelDriver::is_available() {
        update_snapshot(snapshot, |s| {
            s.driver_available = false;
            s.error = Some(AppError::DriverNotInstalled.to_banner());
        });
        return;
    }

    let Some(auth_arc) = &state.auth else {
        update_snapshot(snapshot, |s| {
            s.error = Some(AppError::AuthRequired.to_banner());
        });
        return;
    };

    if let Err(err) = swifttunnel_core::vpn::connect_policy::wait_for_startup_recovery(
        state.startup_recovery_done.clone(),
        Duration::from_secs(10),
    )
    .await
    {
        update_snapshot(snapshot, |s| {
            s.error = Some(AppError::Other(err).to_banner());
        });
        return;
    }

    update_snapshot(snapshot, |s| {
        s.vpn = VpnStatus::Connecting("Authenticating session...".to_string());
        s.error = None;
        s.notice = None;
    });

    let access_token = match auth_arc.lock().await.get_access_token().await {
        Ok(token) => token,
        Err(err) => {
            let banner = AppError::from(err).to_banner();
            update_snapshot(snapshot, |s| {
                s.vpn = VpnStatus::Disconnected;
                s.error = Some(banner);
            });
            return;
        }
    };

    let (target_region, candidates) = {
        let sl = state.server_list.read();
        match connect_candidates(
            &sl,
            &state.settings.selected_region,
            state.settings.auto_routing_enabled,
            state.settings.manual_relay.as_ref(),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                update_snapshot(snapshot, |s| {
                    s.vpn = VpnStatus::Disconnected;
                    s.error = Some(AppError::Other(err).to_banner());
                });
                return;
            }
        }
    };

    let binding_pref = match current_binding_preference(&mut state.settings) {
        Ok(pref) => pref,
        Err(err) => {
            update_snapshot(snapshot, |s| {
                s.vpn = VpnStatus::Disconnected;
                s.error = Some(AppError::Other(err).to_banner());
            });
            return;
        }
    };

    let scope = regional_auto_scope(&state.settings, &target_region);
    state.vpn.set_regional_auto_scope(scope);

    let tunnel_apps: Vec<String> =
        get_tunnel_apps_for_presets(&HashSet::from([GamePreset::Roblox]))
            .into_iter()
            .collect();
    let custom_relay = if state.settings.custom_relay_server.trim().is_empty() {
        None
    } else {
        Some(state.settings.custom_relay_server.clone())
    };

    update_snapshot(snapshot, |s| {
        s.vpn = VpnStatus::Connecting(format!("Connecting to {target_region}..."));
    });

    let connect_result = state
        .vpn
        .connect(
            &access_token,
            &target_region,
            tunnel_apps,
            custom_relay,
            state.settings.auto_routing_enabled,
            candidates,
            state.settings.whitelisted_regions.clone(),
            binding_pref,
            state.settings.game_process_performance,
            state.settings.enable_api_tunneling,
            state.settings.enable_country_ban,
        )
        .await;

    let conn_state = state.vpn.state().await;
    match connect_result {
        Ok(()) => {
            state.settings.last_connected_region = Some(target_region);
            persist_settings_or_report(&state.settings, snapshot);
            update_snapshot(snapshot, |s| {
                s.vpn = vpn_status_from_state(&conn_state);
                s.error = None;
                s.notice = Some("Tunnel active.".to_string());
            });
        }
        Err(err) => {
            let banner = AppError::from(err).to_banner();
            update_snapshot(snapshot, |s| {
                s.vpn = vpn_status_from_state(&conn_state);
                s.error = Some(banner);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_snapshot_defaults_are_sane_and_safe() {
        let snap = BackendSnapshot::default();
        assert_eq!(snap.revision, 0);
        assert_eq!(snap.auth, AuthStatus::SignedOut);
        assert_eq!(snap.vpn, VpnStatus::Disconnected);
        assert_eq!(snap.selected_region, "singapore");
        assert!(snap.auto_routing_enabled);
        assert!(!snap.enable_country_ban);
        assert!(!snap.enable_api_tunneling);
        assert!(snap.error.is_none());
        assert!(snap.notice.is_none());
        assert!(snap.servers_loading);
        assert!(snap.regions.is_empty());
    }

    #[test]
    fn auth_status_helpers_report_signed_in_and_email() {
        assert!(!AuthStatus::SignedOut.is_signed_in());
        assert_eq!(AuthStatus::SignedOut.email(), None);

        let signed_in = AuthStatus::SignedIn {
            email: "player@swifttunnel.net".to_string(),
            user_id: "uid-1".to_string(),
            is_tester: true,
        };
        assert!(signed_in.is_signed_in());
        assert_eq!(signed_in.email(), Some("player@swifttunnel.net"));
    }

    #[test]
    fn vpn_status_helpers_distinguish_busy_and_connected() {
        assert!(!VpnStatus::Disconnected.is_connected());
        assert!(!VpnStatus::Disconnected.is_busy());
        assert!(VpnStatus::Connecting("init".into()).is_busy());
        assert!(VpnStatus::Disconnecting.is_busy());
        let connected = VpnStatus::Connected {
            region: "singapore".into(),
            endpoint: "1.2.3.4:51821".into(),
            assigned_ip: "10.0.0.2".into(),
            relay_status: None,
            split_tunnel_active: true,
            tunneled_processes: vec!["RobloxPlayerBeta.exe".into()],
            uptime_secs: 42,
        };
        assert!(connected.is_connected());
        assert!(!connected.is_busy());
    }
}
