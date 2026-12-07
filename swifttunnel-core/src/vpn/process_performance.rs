use crate::settings::GameProcessPerformanceSettings;
use std::collections::HashMap;

const GPU_PREFERENCES_KEY_PATH: &str = r"HKCU\Software\Microsoft\DirectX\UserGpuPreferences";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GameProcessPerformancePolicy {
    pub high_performance_gpu_binding: bool,
    pub prefer_performance_cores: bool,
    pub unbind_cpu0: bool,
}

impl GameProcessPerformancePolicy {
    pub fn is_enabled(self) -> bool {
        self.high_performance_gpu_binding || self.prefer_performance_cores || self.unbind_cpu0
    }
}

impl From<GameProcessPerformanceSettings> for GameProcessPerformancePolicy {
    fn from(value: GameProcessPerformanceSettings) -> Self {
        Self {
            high_performance_gpu_binding: value.high_performance_gpu_binding,
            prefer_performance_cores: value.prefer_performance_cores,
            unbind_cpu0: value.unbind_cpu0,
        }
    }
}

#[derive(Debug, Clone)]
struct TemporarySetting<T> {
    original: T,
    applied: T,
}

fn restore_setting<T: PartialEq>(
    slot: &mut Option<TemporarySetting<T>>,
    read: impl FnOnce() -> Result<T, String>,
    restore: impl FnOnce(&T) -> Result<(), String>,
) -> Result<(), String> {
    if let Some(setting) = slot {
        if read()? == setting.applied {
            restore(&setting.original)?;
        }
        *slot = None;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct AppliedProcessState {
    process_name: String,
    #[cfg(windows)]
    created: Option<u64>,
    affinity: Option<TemporarySetting<usize>>,
    cpu_sets: Option<TemporarySetting<Vec<u32>>>,
    gpu_registry_key: Option<String>,
    #[cfg(windows)]
    original_priority_class: Option<u32>,
    #[cfg(windows)]
    pinned_thread_count: Option<u32>,
    #[cfg(windows)]
    last_thread_pin_at: Option<std::time::Instant>,
}

impl AppliedProcessState {
    fn new(process_name: String) -> Self {
        Self {
            process_name,
            #[cfg(windows)]
            created: None,
            affinity: None,
            cpu_sets: None,
            gpu_registry_key: None,
            #[cfg(windows)]
            original_priority_class: None,
            #[cfg(windows)]
            pinned_thread_count: None,
            #[cfg(windows)]
            last_thread_pin_at: None,
        }
    }

    fn has_any_applied_control(&self) -> bool {
        #[cfg(windows)]
        let pinned = self.pinned_thread_count.is_some() || self.original_priority_class.is_some();
        #[cfg(not(windows))]
        let pinned = false;
        self.affinity.is_some()
            || self.cpu_sets.is_some()
            || self.gpu_registry_key.is_some()
            || pinned
    }
}

/// Physical core summary discovered via `GetLogicalProcessorInformationEx`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalCore {
    pub primary_cpu: usize,
    pub full_mask: usize,
    pub efficiency_class: u8,
    pub l3_cache_bytes: u32,
}

/// Deterministic core allocation plan for Roblox `"Main"` thread pinning,
/// physical-core-only worker execution (no SMT), and background app quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobloxCorePlan {
    pub main_cpu: usize,
    pub main_mask: usize,
    pub worker_mask: usize,
    pub quarantine_mask: usize,
}

const REPIN_THREAD_GROWTH_THRESHOLD: u32 = 6;
const REPIN_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(15);

/// Background desktop apps quarantined onto non-game cores while Roblox runs.
/// `dwm.exe` is intentionally excluded and never pinned.
const QUARANTINE_APP_NAMES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "discord.exe",
    "spotify.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "onedrive.exe",
];

#[cfg(windows)]
#[derive(Debug, Clone)]
struct QuarantinedProcessState {
    created: u64,
    affinity: TemporarySetting<usize>,
}

/// Plan isolated `"Main"` core, physical-only worker cores (no SMT), and
/// background quarantine cores from the host CPU's physical topology.
///
/// - Prefers the largest-L3 CCD (AMD 3D V-Cache CCD0) and highest
///   `efficiency_class` (Intel hybrid P-cores) for Roblox.
/// - Places `"Main"` on a single isolated physical core (preferring non-CPU0
///   when enough top-tier cores exist) with its SMT sibling completely idle.
/// - Places workers across the remaining physical cores only (no SMT siblings),
///   reserving 1-2 cores for GPU/NIC IRQs and OS/quarantined apps.
pub fn plan_roblox_cores(cores: &[PhysicalCore]) -> Option<RobloxCorePlan> {
    if cores.len() < 4 {
        return None;
    }

    let max_l3 = cores.iter().map(|c| c.l3_cache_bytes).max().unwrap_or(0);
    let max_eff = cores
        .iter()
        .filter(|c| c.l3_cache_bytes == max_l3)
        .map(|c| c.efficiency_class)
        .max()
        .unwrap_or(0);

    let mut top_tier: Vec<&PhysicalCore> = cores
        .iter()
        .filter(|c| c.l3_cache_bytes == max_l3 && c.efficiency_class == max_eff)
        .collect();
    top_tier.sort_by_key(|c| c.primary_cpu);

    let mut other_tier: Vec<&PhysicalCore> = cores
        .iter()
        .filter(|c| !(c.l3_cache_bytes == max_l3 && c.efficiency_class == max_eff))
        .collect();
    other_tier.sort_by_key(|c| c.primary_cpu);

    // If the top tier is too tiny (< 3 physical cores), fall back to all cores
    // ordered by best tier first.
    if top_tier.len() < 3 {
        top_tier.extend(other_tier.drain(..));
    }

    // Reserve non-top-tier cores (E-cores or non-V-Cache CCD) for quarantine when
    // present; otherwise peel off the last physical core(s) for OS/quarantine.
    let quarantine_cores: Vec<&PhysicalCore> = if !other_tier.is_empty() {
        other_tier.into_iter().take(4).collect()
    } else {
        let reserve = if top_tier.len() >= 8 { 2 } else { 1 };
        let split_at = top_tier.len().saturating_sub(reserve);
        top_tier.split_off(split_at)
    };

    if top_tier.len() < 2 || quarantine_cores.is_empty() {
        return None;
    }

    // Prefer a non-CPU0 physical core for "Main" so timer/DPC interrupts on CPU0
    // stay off the render thread, while still using CPU0 if no other choice exists.
    let main_idx = if top_tier.len() >= 3 && top_tier[0].primary_cpu == 0 {
        1
    } else {
        0
    };
    let main_core = top_tier.remove(main_idx);

    let mut worker_mask = 0usize;
    for core in &top_tier {
        if core.primary_cpu < usize::BITS as usize {
            worker_mask |= 1usize << core.primary_cpu;
        }
    }

    // Keep CPU0 out of worker_mask too if we still have >= 4 physical worker cores.
    if (worker_mask & 1) != 0 && worker_mask.count_ones() >= 5 {
        worker_mask &= !1usize;
    }

    let mut quarantine_mask = 0usize;
    for core in &quarantine_cores {
        quarantine_mask |= core.full_mask;
    }

    let main_mask = 1usize.checked_shl(main_core.primary_cpu as u32)?;
    if worker_mask == 0 || quarantine_mask == 0 {
        return None;
    }

    Some(RobloxCorePlan {
        main_cpu: main_core.primary_cpu,
        main_mask,
        worker_mask,
        quarantine_mask,
    })
}

pub(crate) fn should_repin_roblox_threads(
    pinned_count: Option<u32>,
    last_pin_elapsed: Option<std::time::Duration>,
    current_thread_count: u32,
) -> bool {
    let Some(pinned) = pinned_count else {
        return true;
    };
    let cooldown_passed = last_pin_elapsed.is_none_or(|elapsed| elapsed >= REPIN_COOLDOWN);
    cooldown_passed && current_thread_count >= pinned.saturating_add(REPIN_THREAD_GROWTH_THRESHOLD)
}

pub(crate) fn is_quarantine_background_app(process_name: &str) -> bool {
    let lower = process_name.to_ascii_lowercase();
    lower != "dwm.exe" && QUARANTINE_APP_NAMES.contains(&lower.as_str())
}

#[derive(Debug, Clone)]
struct GpuPreferenceSnapshot {
    value_name: String,
    previous_value: Option<String>,
    applied_value: String,
    ref_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CpuSetDescriptor {
    pub id: u32,
    pub group: u16,
    pub logical_processor_index: u8,
    pub efficiency_class: u8,
    pub parked: bool,
    pub allocated_to_other_process: bool,
}

pub struct GameProcessPerformanceManager {
    policy: GameProcessPerformancePolicy,
    active_processes: HashMap<u32, AppliedProcessState>,
    gpu_preferences: HashMap<String, GpuPreferenceSnapshot>,
    failed_attempts: HashMap<u32, (String, std::time::Instant)>,
    #[cfg(windows)]
    gpu_journal: Option<crate::gpu_recovery::Journal>,
    #[cfg(windows)]
    core_plan: Option<RobloxCorePlan>,
    #[cfg(windows)]
    quarantined_apps: HashMap<u32, QuarantinedProcessState>,
}

impl GameProcessPerformanceManager {
    pub fn new(policy: GameProcessPerformancePolicy) -> Self {
        #[cfg(windows)]
        let core_plan = detect_windows_physical_cores()
            .as_deref()
            .and_then(plan_roblox_cores);
        Self {
            policy,
            active_processes: HashMap::new(),
            gpu_preferences: HashMap::new(),
            failed_attempts: HashMap::new(),
            #[cfg(windows)]
            gpu_journal: None,
            #[cfg(windows)]
            core_plan,
            #[cfg(windows)]
            quarantined_apps: HashMap::new(),
        }
    }

    pub fn policy(&self) -> GameProcessPerformancePolicy {
        self.policy
    }

    pub fn sync_targets(&mut self, running_targets: &[(u32, String)]) {
        if !self.policy.is_enabled() {
            return;
        }

        let mut desired: HashMap<u32, String> = HashMap::with_capacity(running_targets.len());
        for (pid, name) in running_targets {
            desired.entry(*pid).or_insert_with(|| name.clone());
        }

        for (&pid, name) in &desired {
            #[cfg(windows)]
            if let Some(original) = self
                .active_processes
                .get(&pid)
                .and_then(|state| state.created)
                && process_creation_for_pid(pid).is_some_and(|current| original != current)
            {
                self.revert_for_process(pid, "process_replaced");
            }
            if !self.active_processes.contains_key(&pid) {
                if self
                    .failed_attempts
                    .get(&pid)
                    .is_some_and(|(previous_name, at)| {
                        previous_name == name && at.elapsed() < std::time::Duration::from_secs(10)
                    })
                {
                    continue;
                }
                self.apply_for_process(pid, name.clone());
            }
        }
        self.failed_attempts
            .retain(|pid, _| desired.contains_key(pid));

        let stale_pids: Vec<u32> = self
            .active_processes
            .keys()
            .filter(|pid| !desired.contains_key(pid))
            .copied()
            .collect();

        for pid in stale_pids {
            self.revert_for_process(pid, "process_exit");
        }

        #[cfg(windows)]
        self.sync_roblox_thread_pinning_and_quarantine();
    }

    pub fn cleanup_all(&mut self, reason: &str) {
        crate::utils::blocking_step(|| self.cleanup_all_inner(reason));
    }

    fn cleanup_all_inner(&mut self, reason: &str) {
        self.failed_attempts.clear();
        #[cfg(windows)]
        self.restore_quarantined_apps(reason);
        let tracked: Vec<u32> = self.active_processes.keys().copied().collect();
        for pid in tracked {
            self.revert_for_process(pid, reason);
        }

        #[cfg(windows)]
        if let Some(journal) = &self.gpu_journal {
            // Includes originals saved before a write that failed verification
            // and never made it into the in-memory applied-process map.
            if let Err(error) = journal.cleanup(restore_gpu_change) {
                log::warn!("Runtime GPU originals remain on disk for recovery: {error}");
            }
        }

        #[cfg(windows)]
        if !self.active_processes.is_empty() {
            log::warn!(
                "Process tuning restore has pending originals; they remain available for retry"
            );
        }

        #[cfg(not(windows))]
        {
            self.gpu_preferences.clear();
        }
    }

    fn apply_for_process(&mut self, pid: u32, process_name: String) {
        let mut state = AppliedProcessState::new(process_name.clone());

        #[cfg(windows)]
        {
            self.apply_windows_process_controls(pid, &mut state);
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            let _ = &mut state;
            log::debug!("Process tuning is only supported on Windows");
        }

        if state.has_any_applied_control() {
            self.failed_attempts.remove(&pid);
            self.active_processes.insert(pid, state);
        } else {
            self.failed_attempts
                .insert(pid, (process_name.clone(), std::time::Instant::now()));
            log::info!(
                "Process tuning: no controls applied for '{}' (PID {})",
                process_name,
                pid
            );
        }
    }

    fn revert_for_process(&mut self, pid: u32, reason: &str) {
        let Some(mut state) = self.active_processes.remove(&pid) else {
            return;
        };

        #[cfg(windows)]
        {
            self.revert_windows_process_controls(pid, &mut state, reason);
            if state.has_any_applied_control() {
                self.active_processes.insert(pid, state);
            }
        }

        #[cfg(not(windows))]
        {
            let _ = reason;
            log::debug!(
                "Process tuning revert skipped for '{}' (PID {}) on non-Windows",
                state.process_name,
                pid
            );
        }
    }

    #[cfg(windows)]
    fn apply_windows_process_controls(&mut self, pid: u32, state: &mut AppliedProcessState) {
        use windows::Win32::Foundation::CloseHandle;
        let Some(handle) = open_process_for_tuning(pid) else {
            log::warn!(
                "Process tuning could not open {} (PID {pid})",
                state.process_name
            );
            return;
        };
        let identity = crate::process_snapshot::creation_time(handle);
        let image = crate::process_snapshot::image_for_handle(handle);
        if let (Ok(created), Ok(image)) = (identity, image) {
            if crate::process_names::process_name_matches_alias(&image, &state.process_name) {
                state.created = Some(created);
                if self.policy.prefer_performance_cores || self.policy.unbind_cpu0 {
                    if is_roblox_player_process(&state.process_name)
                        && let Some(plan) = self.core_plan.clone()
                    {
                        self.apply_roblox_main_thread_pinning(pid, handle, &plan, state);
                    } else {
                        self.apply_cpu_policy_for_process(pid, handle, state);
                    }
                }
                if self.policy.high_performance_gpu_binding {
                    self.apply_gpu_binding(pid, &image, state);
                }
            }
        } else {
            log::warn!(
                "Process tuning could not verify {} (PID {pid}); controls were skipped",
                state.process_name
            );
        }
        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    #[cfg(windows)]
    fn revert_windows_process_controls(
        &mut self,
        pid: u32,
        state: &mut AppliedProcessState,
        reason: &str,
    ) {
        use windows::Win32::Foundation::CloseHandle;
        if state.cpu_sets.is_some() || state.affinity.is_some() {
            if let Some(handle) = open_process_for_tuning(pid) {
                match crate::process_snapshot::creation_time(handle) {
                    Ok(created) if state.created == Some(created) => {
                        if let Some(orig_prio) = state.original_priority_class.take() {
                            unsafe {
                                let _ = windows::Win32::System::Threading::SetPriorityClass(
                                    handle,
                                    windows::Win32::System::Threading::PROCESS_CREATION_FLAGS(
                                        orig_prio,
                                    ),
                                );
                            }
                        }
                        state.pinned_thread_count = None;
                        state.last_thread_pin_at = None;
                        if state.cpu_sets.is_some() {
                            let result = cpu_set_api()
                                .ok_or_else(|| "CPU Sets API is unavailable".to_string())
                                .and_then(|api| {
                                    restore_setting(
                                        &mut state.cpu_sets,
                                        || {
                                            get_process_default_cpu_sets(api, handle).map(
                                                |mut ids| {
                                                    ids.sort_unstable();
                                                    ids.dedup();
                                                    ids
                                                },
                                            )
                                        },
                                        |original| {
                                            set_process_default_cpu_sets(api, handle, original)
                                        },
                                    )
                                });
                            if let Err(error) = result {
                                log::warn!(
                                    "CPU set restore for {} (PID {pid}) failed: {error}",
                                    state.process_name
                                );
                            }
                        }
                        let result = restore_setting(
                            &mut state.affinity,
                            || {
                                let (mut current, mut system) = (0, 0);
                                unsafe {
                                    windows::Win32::System::Threading::GetProcessAffinityMask(
                                        handle,
                                        &mut current,
                                        &mut system,
                                    )
                                }
                                .map_err(|error| error.to_string())?;
                                Ok(current)
                            },
                            |original| {
                                unsafe {
                                    windows::Win32::System::Threading::SetProcessAffinityMask(
                                        handle, *original,
                                    )
                                }
                                .map_err(|error| error.to_string())
                            },
                        );
                        if let Err(error) = result {
                            log::warn!(
                                "Affinity restore for {} (PID {pid}) failed: {error}",
                                state.process_name
                            );
                        }
                    }
                    Ok(_) => {
                        state.cpu_sets = None;
                        state.affinity = None;
                    }
                    Err(error) => log::warn!("Could not verify process for restore: {error}"),
                }
                unsafe {
                    let _ = CloseHandle(handle);
                }
            } else if crate::process_snapshot::contains_pid(pid).is_ok_and(|present| !present) {
                state.cpu_sets = None;
                state.affinity = None;
            }
        }
        if let Some(key) = state.gpu_registry_key.clone()
            && self.decrement_gpu_binding_reference(&key, &state.process_name, pid, reason)
        {
            state.gpu_registry_key = None;
        }
    }

    #[cfg(windows)]
    fn apply_roblox_main_thread_pinning(
        &self,
        pid: u32,
        process: windows::Win32::Foundation::HANDLE,
        plan: &RobloxCorePlan,
        state: &mut AppliedProcessState,
    ) {
        use windows::Win32::System::Threading::{
            GetPriorityClass, HIGH_PRIORITY_CLASS, SetPriorityClass,
        };

        if state.original_priority_class.is_none() {
            let prev = unsafe { GetPriorityClass(process) };
            if prev != 0 && prev != HIGH_PRIORITY_CLASS.0 {
                if unsafe { SetPriorityClass(process, HIGH_PRIORITY_CLASS) }.is_ok() {
                    state.original_priority_class = Some(prev);
                }
            }
        }

        match pin_roblox_threads_for_pid(pid, plan) {
            Ok((total_threads, found_main)) => {
                state.pinned_thread_count = Some(total_threads);
                state.last_thread_pin_at = Some(std::time::Instant::now());
                log::info!(
                    "Roblox thread pinning applied (PID {pid}): main_cpu={} (named_main={}), worker_mask=0x{:X}, threads={}",
                    plan.main_cpu,
                    found_main,
                    plan.worker_mask,
                    total_threads
                );
            }
            Err(e) => {
                log::warn!("Roblox thread pinning skipped for PID {pid}: {e}");
            }
        }
    }

    /// One-shot repin on place-hop thread growth (+6 threads, >= 15s cooldown)
    /// and background app quarantine while Roblox is active. Uses process-level
    /// `cntThreads` instead of tight `TH32CS_SNAPTHREAD` polling.
    #[cfg(windows)]
    fn sync_roblox_thread_pinning_and_quarantine(&mut self) {
        let Some(plan) = self.core_plan.clone() else {
            return;
        };

        let roblox_pids: Vec<u32> = self
            .active_processes
            .iter()
            .filter(|(_, st)| is_roblox_player_process(&st.process_name))
            .map(|(&pid, _)| pid)
            .collect();

        if roblox_pids.is_empty() {
            if !self.quarantined_apps.is_empty() {
                self.restore_quarantined_apps("roblox_exited");
            }
            return;
        }

        // Check thread counts from a single cheap process snapshot (no SNAPTHREAD).
        let thread_counts = query_process_thread_counts(&roblox_pids);
        for pid in roblox_pids {
            let Some(&current_threads) = thread_counts.get(&pid) else {
                continue;
            };
            let should_repin = self.active_processes.get(&pid).is_some_and(|st| {
                should_repin_roblox_threads(
                    st.pinned_thread_count,
                    st.last_thread_pin_at.map(|t| t.elapsed()),
                    current_threads,
                )
            });
            if should_repin {
                if let Ok((total, found_main)) = pin_roblox_threads_for_pid(pid, &plan) {
                    if let Some(st) = self.active_processes.get_mut(&pid) {
                        st.pinned_thread_count = Some(total);
                        st.last_thread_pin_at = Some(std::time::Instant::now());
                    }
                    log::info!(
                        "Roblox place-hop repin (PID {pid}): main_cpu={} (named_main={}), threads={}",
                        plan.main_cpu,
                        found_main,
                        total
                    );
                }
            }
        }

        // Quarantine background desktop apps onto non-Roblox cores while Roblox runs.
        self.apply_background_app_quarantine(plan.quarantine_mask);
    }

    #[cfg(windows)]
    fn apply_background_app_quarantine(&mut self, quarantine_mask: usize) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{GetProcessAffinityMask, SetProcessAffinityMask};

        let Ok(procs) = crate::process_snapshot::list_named(QUARANTINE_APP_NAMES) else {
            return;
        };
        let mut live_pids = std::collections::HashSet::with_capacity(procs.len());
        for proc_info in procs {
            if !is_quarantine_background_app(&proc_info.name) {
                continue;
            }
            live_pids.insert(proc_info.pid);
            if self.quarantined_apps.contains_key(&proc_info.pid) {
                continue;
            }
            let Some(handle) = open_process_for_tuning(proc_info.pid) else {
                continue;
            };
            if let Ok(created) = crate::process_snapshot::creation_time(handle) {
                let (mut proc_mask, mut sys_mask) = (0usize, 0usize);
                if unsafe { GetProcessAffinityMask(handle, &mut proc_mask, &mut sys_mask) }.is_ok()
                {
                    let target_mask = quarantine_mask & sys_mask;
                    if target_mask != 0
                        && proc_mask != target_mask
                        && unsafe { SetProcessAffinityMask(handle, target_mask) }.is_ok()
                    {
                        self.quarantined_apps.insert(
                            proc_info.pid,
                            QuarantinedProcessState {
                                created,
                                affinity: TemporarySetting {
                                    original: proc_mask,
                                    applied: target_mask,
                                },
                            },
                        );
                    }
                }
            }
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
        self.quarantined_apps
            .retain(|pid, _| live_pids.contains(pid));
    }

    #[cfg(windows)]
    fn restore_quarantined_apps(&mut self, reason: &str) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{GetProcessAffinityMask, SetProcessAffinityMask};

        let drained: Vec<(u32, QuarantinedProcessState)> = self.quarantined_apps.drain().collect();
        let mut restored = 0usize;
        for (pid, st) in drained {
            let Some(handle) = open_process_for_tuning(pid) else {
                continue;
            };
            if crate::process_snapshot::creation_time(handle)
                .is_ok_and(|created| created == st.created)
            {
                let mut slot = Some(st.affinity.clone());
                let res = restore_setting(
                    &mut slot,
                    || {
                        let (mut cur, mut sys) = (0usize, 0usize);
                        unsafe { GetProcessAffinityMask(handle, &mut cur, &mut sys) }
                            .map_err(|e| e.to_string())?;
                        Ok(cur)
                    },
                    |orig| {
                        unsafe { SetProcessAffinityMask(handle, *orig) }.map_err(|e| e.to_string())
                    },
                );
                if res.is_ok() {
                    restored += 1;
                }
            }
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
        if restored > 0 {
            log::info!("Restored affinity for {restored} quarantined background app(s) ({reason})");
        }
    }

    #[cfg(windows)]
    fn apply_cpu_policy_for_process(
        &self,
        pid: u32,
        process: windows::Win32::Foundation::HANDLE,
        state: &mut AppliedProcessState,
    ) {
        let mut cpu_sets_applied = false;

        if self.policy.prefer_performance_cores || self.policy.unbind_cpu0 {
            match self.try_apply_cpu_sets_policy(pid, process, state) {
                Ok(()) => {
                    cpu_sets_applied = true;
                }
                Err(e) => {
                    log::warn!(
                        "Process tuning: CPU Sets policy unavailable for '{}' (PID {}): {}",
                        state.process_name,
                        pid,
                        e
                    );
                }
            }
        }

        if !cpu_sets_applied {
            if self.policy.unbind_cpu0 {
                self.apply_affinity_cpu0_unbind_fallback(pid, process, state);
            }
            if self.policy.prefer_performance_cores {
                log::warn!(
                    "Process tuning: P-core preference for '{}' (PID {}) requires CPU Sets API; fallback cannot guarantee hybrid-core steering",
                    state.process_name,
                    pid
                );
            }
        }
    }

    #[cfg(windows)]
    fn try_apply_cpu_sets_policy(
        &self,
        pid: u32,
        process: windows::Win32::Foundation::HANDLE,
        state: &mut AppliedProcessState,
    ) -> Result<(), String> {
        let api =
            cpu_set_api().ok_or_else(|| "CPU Sets API not exported by kernel32".to_string())?;
        self.try_apply_cpu_sets_policy_with_api(api, pid, process, state)
    }

    #[cfg(windows)]
    fn try_apply_cpu_sets_policy_with_api(
        &self,
        api: CpuSetApi,
        pid: u32,
        process: windows::Win32::Foundation::HANDLE,
        state: &mut AppliedProcessState,
    ) -> Result<(), String> {
        let cpu_sets = query_system_cpu_sets(api, process)?;
        if cpu_sets.is_empty() {
            return Err("No system CPU sets were reported".to_string());
        }

        let selected = select_cpu_set_ids(
            &cpu_sets,
            self.policy.prefer_performance_cores,
            self.policy.unbind_cpu0,
        );

        if selected.is_empty() {
            return Err("No eligible CPU set IDs after policy filters".to_string());
        }

        let original = get_process_default_cpu_sets(api, process).map_err(|error| {
            format!("Original CPU sets could not be read; selection was left unchanged: {error}")
        })?;

        set_process_default_cpu_sets(api, process, &selected)?;

        state.cpu_sets = Some(TemporarySetting {
            original,
            applied: selected.clone(),
        });

        log::info!(
            "Process tuning: applied CPU sets {:?} to '{}' (PID {}) (prefer_p_cores={}, unbind_cpu0={})",
            selected,
            state.process_name,
            pid,
            self.policy.prefer_performance_cores,
            self.policy.unbind_cpu0
        );

        Ok(())
    }

    #[cfg(windows)]
    fn apply_affinity_cpu0_unbind_fallback(
        &self,
        pid: u32,
        process: windows::Win32::Foundation::HANDLE,
        state: &mut AppliedProcessState,
    ) {
        let mut process_mask: usize = 0;
        let mut system_mask: usize = 0;

        unsafe {
            if let Err(e) = windows::Win32::System::Threading::GetProcessAffinityMask(
                process,
                &mut process_mask,
                &mut system_mask,
            ) {
                log::warn!(
                    "Process tuning: failed to query affinity for '{}' (PID {}): {}",
                    state.process_name,
                    pid,
                    e
                );
                return;
            }
        }

        if process_mask == 0 {
            log::warn!(
                "Process tuning: affinity mask is empty for '{}' (PID {}), skipping CPU0 unbind",
                state.process_name,
                pid
            );
            return;
        }

        let updated_mask = compute_affinity_mask_without_cpu0(process_mask);
        if updated_mask == process_mask {
            log::info!(
                "Process tuning: CPU0 unbind not applicable for '{}' (PID {}) on current affinity mask 0x{:X}",
                state.process_name,
                pid,
                process_mask
            );
            return;
        }

        unsafe {
            if let Err(e) =
                windows::Win32::System::Threading::SetProcessAffinityMask(process, updated_mask)
            {
                log::warn!(
                    "Process tuning: failed to apply CPU0 affinity unbind for '{}' (PID {}): {}",
                    state.process_name,
                    pid,
                    e
                );
                return;
            }
        }

        state.affinity = Some(TemporarySetting {
            original: process_mask,
            applied: updated_mask,
        });

        log::info!(
            "Process tuning: applied CPU0 affinity unbind for '{}' (PID {}) (0x{:X} -> 0x{:X})",
            state.process_name,
            pid,
            process_mask,
            updated_mask
        );
    }

    #[cfg(windows)]
    fn apply_gpu_binding(&mut self, pid: u32, process_path: &str, state: &mut AppliedProcessState) {
        let value_name = normalize_gpu_value_name(process_path);
        let map_key = value_name.to_ascii_lowercase();

        if let Some(existing) = self.gpu_preferences.get_mut(&map_key) {
            existing.ref_count += 1;
            state.gpu_registry_key = Some(map_key);
            log::info!(
                "Process tuning: reused GPU preference ref for '{}' (PID {})",
                state.process_name,
                pid
            );
            return;
        }

        let previous_value = match read_gpu_preference_value(&value_name) {
            Ok(value) => value,
            Err(e) => {
                log::warn!(
                    "Process tuning: failed to read previous GPU preference for '{}': {}",
                    value_name,
                    e
                );
                return;
            }
        };

        let applied_value = crate::roblox_optimizer::RobloxOptimizer::high_performance_gpu_value(
            previous_value.as_deref(),
        );
        if previous_value.as_deref() == Some(applied_value.as_str()) && self.gpu_journal.is_none() {
            return;
        }
        if self.gpu_journal.is_none() {
            match crate::gpu_recovery::Journal::new() {
                Ok(journal) => self.gpu_journal = Some(journal),
                Err(error) => {
                    log::warn!(
                        "GPU recovery could not be prepared; GPU setting was left unchanged: {error}"
                    );
                    return;
                }
            }
        }
        let Some(journal) = &self.gpu_journal else {
            return;
        };
        let saved = match journal.prepare(
            crate::gpu_recovery::Change {
                name: value_name.clone(),
                original: previous_value,
                applied: applied_value,
            },
            restore_gpu_change,
        ) {
            Ok(saved) => saved,
            Err(error) => {
                log::warn!(
                    "GPU original could not be saved; GPU setting was left unchanged: {error}"
                );
                return;
            }
        };
        match write_gpu_preference_value(&saved.name, &saved.applied) {
            Ok(()) => {
                self.gpu_preferences.insert(
                    map_key.clone(),
                    GpuPreferenceSnapshot {
                        value_name: value_name.clone(),
                        previous_value: saved.original,
                        applied_value: saved.applied,
                        ref_count: 1,
                    },
                );
                state.gpu_registry_key = Some(map_key);
                log::info!(
                    "Process tuning: applied high-performance GPU preference for '{}' (PID {}) => {}",
                    state.process_name,
                    pid,
                    value_name
                );
            }
            Err(e) => {
                log::warn!(
                    "Process tuning: failed to apply GPU preference for '{}' (PID {}): {}",
                    state.process_name,
                    pid,
                    e
                );
            }
        }
    }

    #[cfg(windows)]
    fn decrement_gpu_binding_reference(
        &mut self,
        gpu_key: &str,
        _process_name: &str,
        _pid: u32,
        _reason: &str,
    ) -> bool {
        let journal = self.gpu_journal.as_ref();
        let restore = |snapshot: &GpuPreferenceSnapshot| {
            let action = || {
                restore_gpu_preference(
                    &snapshot.value_name,
                    &snapshot.previous_value,
                    &snapshot.applied_value,
                )
            };
            if let Some(journal) = journal {
                journal.release(&snapshot.value_name, action)
            } else {
                action()
            }
        };
        // Separate the mutable map borrow from the journal reference.
        Self::release_gpu_reference_from(&mut self.gpu_preferences, gpu_key, restore)
    }

    #[cfg(windows)]
    fn release_gpu_reference_from(
        preferences: &mut HashMap<String, GpuPreferenceSnapshot>,
        key: &str,
        restore: impl FnOnce(&GpuPreferenceSnapshot) -> Result<(), String>,
    ) -> bool {
        let Some(snapshot) = preferences.get_mut(key) else {
            return true;
        };
        if snapshot.ref_count > 1 {
            snapshot.ref_count -= 1;
            return true;
        }
        match restore(snapshot) {
            Ok(()) => {
                preferences.remove(key);
                true
            }
            Err(error) => {
                log::warn!("GPU preference restore failed; original retained: {error}");
                false
            }
        }
    }

    #[cfg(all(windows, test))]
    fn release_gpu_reference_with(
        &mut self,
        key: &str,
        restore: impl FnOnce(&GpuPreferenceSnapshot) -> Result<(), String>,
    ) -> bool {
        Self::release_gpu_reference_from(&mut self.gpu_preferences, key, restore)
    }
}

#[cfg(windows)]
fn restore_gpu_change(change: &crate::gpu_recovery::Change) -> Result<(), String> {
    restore_gpu_preference(&change.name, &change.original, &change.applied)
}

/// Recover only a dead owner's runtime GPU changes. A running Desktop or Lite
/// client owns its own lease and must not be reset by another client's startup.
pub fn recover_gpu_preferences() -> Result<usize, String> {
    #[cfg(windows)]
    {
        crate::gpu_recovery::recover(restore_gpu_change)
    }
    #[cfg(not(windows))]
    {
        Ok(0)
    }
}

pub(crate) fn select_cpu_set_ids(
    cpu_sets: &[CpuSetDescriptor],
    prefer_performance_cores: bool,
    unbind_cpu0: bool,
) -> Vec<u32> {
    let eligible: Vec<_> = cpu_sets
        .iter()
        .filter(|set| {
            !set.allocated_to_other_process
                && !(unbind_cpu0 && set.group == 0 && set.logical_processor_index == 0)
        })
        .collect();
    // Do not filter on the CPU Set "parked" flag. It is a moment-to-moment
    // power-management hint: a core parked when Roblox starts is unparked as
    // soon as load rises. Excluding parked cores pinned Roblox for the whole
    // session to whatever happened to be awake at that instant (often very few
    // cores on Balanced, or one CCD on dual-CCD X3D parts), which costs FPS.
    let mut candidates: Vec<&CpuSetDescriptor> = eligible;

    if prefer_performance_cores
        // Windows documents higher EfficiencyClass values as faster cores.
        && let Some(best_efficiency) = candidates.iter().map(|set| set.efficiency_class).max()
    {
        candidates.retain(|set| set.efficiency_class == best_efficiency);
    }

    let mut ids: Vec<u32> = candidates.into_iter().map(|set| set.id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub(crate) fn compute_affinity_mask_without_cpu0(mask: usize) -> usize {
    if (mask & 1) == 0 {
        return mask;
    }
    if mask.count_ones() <= 1 {
        return mask;
    }
    mask & !1usize
}

fn normalize_gpu_value_name(path: &str) -> String {
    path.trim().replace('/', "\\")
}

#[cfg(windows)]
fn open_process_for_tuning(pid: u32) -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SET_INFORMATION,
    };

    unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            false,
            pid,
        )
        .ok()
        .filter(|handle| !handle.is_invalid())
    }
}

#[cfg(windows)]
fn process_creation_for_pid(pid: u32) -> Option<u64> {
    let handle = open_process_for_tuning(pid)?;
    let created = crate::process_snapshot::creation_time(handle).ok();
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(handle);
    }
    created
}

#[cfg(windows)]
fn read_gpu_preference_value(value_name: &str) -> Result<Option<String>, String> {
    crate::system_optimizer::SystemOptimizer::query_registry_checked(
        GPU_PREFERENCES_KEY_PATH,
        value_name,
    )
    .map_err(|error| error.to_string())
}
#[cfg(windows)]
fn write_gpu_preference_value(value_name: &str, value: &str) -> Result<(), String> {
    crate::system_optimizer::SystemOptimizer::set_registry_string_checked(
        GPU_PREFERENCES_KEY_PATH,
        value_name,
        value,
    )
    .map_err(|error| error.to_string())
}
#[cfg(windows)]
fn restore_gpu_preference(
    value_name: &str,
    previous: &Option<String>,
    applied: &str,
) -> Result<(), String> {
    if read_gpu_preference_value(value_name)?.as_deref() != Some(applied) {
        return Ok(());
    }
    match previous {
        Some(value) => write_gpu_preference_value(value_name, value),
        None => crate::system_optimizer::SystemOptimizer::delete_registry_value_checked(
            GPU_PREFERENCES_KEY_PATH,
            value_name,
        )
        .map_err(|error| error.to_string()),
    }
}

#[cfg(windows)]
type GetSystemCpuSetInformationFn = unsafe extern "system" fn(
    *mut std::ffi::c_void,
    u32,
    *mut u32,
    windows::Win32::Foundation::HANDLE,
    u32,
) -> i32;

#[cfg(windows)]
type GetProcessDefaultCpuSetsFn =
    unsafe extern "system" fn(windows::Win32::Foundation::HANDLE, *mut u32, u32, *mut u32) -> i32;

#[cfg(windows)]
type SetProcessDefaultCpuSetsFn =
    unsafe extern "system" fn(windows::Win32::Foundation::HANDLE, *const u32, u32) -> i32;

#[cfg(windows)]
#[derive(Clone, Copy)]
struct CpuSetApi {
    get_system_cpu_set_information: GetSystemCpuSetInformationFn,
    get_process_default_cpu_sets: GetProcessDefaultCpuSetsFn,
    set_process_default_cpu_sets: SetProcessDefaultCpuSetsFn,
}

#[cfg(windows)]
unsafe extern "system" {
    fn GetModuleHandleW(lpmodulename: *const u16) -> isize;
    fn GetProcAddress(hmodule: isize, lpprocname: *const u8) -> *const std::ffi::c_void;
}

#[cfg(windows)]
fn cpu_set_api() -> Option<CpuSetApi> {
    static CPU_SET_API: std::sync::OnceLock<Option<CpuSetApi>> = std::sync::OnceLock::new();
    *CPU_SET_API.get_or_init(load_cpu_set_api)
}

#[cfg(windows)]
fn load_cpu_set_api() -> Option<CpuSetApi> {
    let get_system = kernel32_proc_address(b"GetSystemCpuSetInformation\0")?;
    let get_process = kernel32_proc_address(b"GetProcessDefaultCpuSets\0")?;
    let set_process = kernel32_proc_address(b"SetProcessDefaultCpuSets\0")?;

    let api = unsafe {
        CpuSetApi {
            get_system_cpu_set_information: std::mem::transmute::<
                *const std::ffi::c_void,
                GetSystemCpuSetInformationFn,
            >(get_system),
            get_process_default_cpu_sets: std::mem::transmute::<
                *const std::ffi::c_void,
                GetProcessDefaultCpuSetsFn,
            >(get_process),
            set_process_default_cpu_sets: std::mem::transmute::<
                *const std::ffi::c_void,
                SetProcessDefaultCpuSetsFn,
            >(set_process),
        }
    };

    Some(api)
}

#[cfg(windows)]
fn kernel32_proc_address(symbol: &'static [u8]) -> Option<*const std::ffi::c_void> {
    let module_name: Vec<u16> = "kernel32.dll"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module == 0 {
        return None;
    }

    let address = unsafe { GetProcAddress(module, symbol.as_ptr()) };
    if address.is_null() {
        None
    } else {
        Some(address)
    }
}

#[cfg(windows)]
fn query_system_cpu_sets(
    api: CpuSetApi,
    process: windows::Win32::Foundation::HANDLE,
) -> Result<Vec<CpuSetDescriptor>, String> {
    let mut needed_len: u32 = 0;
    unsafe {
        (api.get_system_cpu_set_information)(std::ptr::null_mut(), 0, &mut needed_len, process, 0);
    }

    if needed_len == 0 || needed_len > 1024 * 1024 {
        return Err("CPU Sets API returned an invalid buffer length".to_string());
    }

    let mut buffer = vec![0u8; needed_len as usize];
    let ok = unsafe {
        (api.get_system_cpu_set_information)(
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
            needed_len,
            &mut needed_len,
            process,
            0,
        )
    };

    if ok == 0 {
        return Err(format!(
            "GetSystemCpuSetInformation failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    if needed_len as usize > buffer.len() {
        return Err("CPU Sets API returned more data than its buffer".into());
    }
    buffer.truncate(needed_len as usize);
    Ok(parse_cpu_set_buffer(&buffer))
}

#[cfg(windows)]
fn parse_cpu_set_buffer(buffer: &[u8]) -> Vec<CpuSetDescriptor> {
    const CPU_SET_INFO_TYPE: u32 = 0;

    let mut output = Vec::new();
    let mut offset = 0usize;

    while offset + 8 <= buffer.len() {
        let size = match read_u32_le(buffer, offset) {
            Some(v) if v >= 8 => v as usize,
            _ => break,
        };

        if offset + size > buffer.len() {
            break;
        }

        let info_type = read_u32_le(buffer, offset + 4).unwrap_or(u32::MAX);

        // For CpuSet records, parse only the fields we need from documented offsets.
        if info_type == CPU_SET_INFO_TYPE
            && size >= 24
            && let Some(id) = read_u32_le(buffer, offset + 8)
        {
            let logical_processor_index = buffer[offset + 14];
            let efficiency_class = buffer[offset + 18];
            let all_flags = buffer[offset + 19];
            let parked = (all_flags & 0x01) != 0;

            output.push(CpuSetDescriptor {
                id,
                group: u16::from_le_bytes([buffer[offset + 12], buffer[offset + 13]]),
                logical_processor_index,
                efficiency_class,
                parked,
                allocated_to_other_process: all_flags & 0x02 != 0 && all_flags & 0x04 == 0,
            });
        }

        offset += size;
    }

    output
}

#[cfg(windows)]
fn read_u32_le(buffer: &[u8], offset: usize) -> Option<u32> {
    let slice = buffer.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(windows)]
fn get_process_default_cpu_sets(
    api: CpuSetApi,
    process: windows::Win32::Foundation::HANDLE,
) -> Result<Vec<u32>, String> {
    let mut required_count: u32 = 0;
    let first_ok = unsafe {
        (api.get_process_default_cpu_sets)(process, std::ptr::null_mut(), 0, &mut required_count)
    };

    if first_ok != 0 && required_count == 0 {
        return Ok(Vec::new());
    }

    if required_count == 0 || required_count > 65536 {
        return Err(format!(
            "GetProcessDefaultCpuSets sizing call failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut ids = vec![0u32; required_count as usize];
    let second_ok = unsafe {
        (api.get_process_default_cpu_sets)(
            process,
            ids.as_mut_ptr(),
            ids.len() as u32,
            &mut required_count,
        )
    };

    if second_ok == 0 {
        return Err(format!(
            "GetProcessDefaultCpuSets query call failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    if required_count as usize > ids.len() {
        return Err("CPU Sets API returned more IDs than its buffer".into());
    }
    ids.truncate(required_count as usize);
    Ok(ids)
}

#[cfg(windows)]
fn set_process_default_cpu_sets(
    api: CpuSetApi,
    process: windows::Win32::Foundation::HANDLE,
    ids: &[u32],
) -> Result<(), String> {
    let ptr = if ids.is_empty() {
        std::ptr::null()
    } else {
        ids.as_ptr()
    };

    let ok = unsafe { (api.set_process_default_cpu_sets)(process, ptr, ids.len() as u32) };
    if ok == 0 {
        return Err(format!(
            "SetProcessDefaultCpuSets failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}

fn is_roblox_player_process(name: &str) -> bool {
    name.eq_ignore_ascii_case("RobloxPlayerBeta.exe")
}

#[cfg(windows)]
fn detect_windows_physical_cores() -> Option<Vec<PhysicalCore>> {
    use windows::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, RelationCache, RelationProcessorCore,
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };

    fn query_relation(
        rel: windows::Win32::System::SystemInformation::LOGICAL_PROCESSOR_RELATIONSHIP,
    ) -> Option<Vec<u8>> {
        let mut len: u32 = 0;
        let _ = unsafe { GetLogicalProcessorInformationEx(rel, None, &mut len) };
        if len == 0 || len > 4 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        unsafe {
            GetLogicalProcessorInformationEx(
                rel,
                Some(
                    buf.as_mut_ptr()
                        .cast::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(),
                ),
                &mut len,
            )
            .ok()?;
        }
        buf.truncate(len as usize);
        Some(buf)
    }

    // Collect L3 cache sizes per Group-0 logical processor mask.
    let mut l3_regions: Vec<(usize, u32)> = Vec::new();
    if let Some(cache_buf) = query_relation(RelationCache) {
        let mut off = 0usize;
        while off + std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>()
            <= cache_buf.len()
        {
            let info = unsafe {
                &*(cache_buf.as_ptr().add(off) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)
            };
            let size = info.Size as usize;
            if size == 0 || off + size > cache_buf.len() {
                break;
            }
            let cache = unsafe { &info.Anonymous.Cache };
            let group_mask = unsafe { cache.Anonymous.GroupMask };
            if cache.Level == 3 && group_mask.Group == 0 {
                l3_regions.push((group_mask.Mask, cache.CacheSize));
            }
            off += size;
        }
    }

    let core_buf = query_relation(RelationProcessorCore)?;
    let mut cores = Vec::new();
    let mut off = 0usize;
    while off + std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>() <= core_buf.len() {
        let info = unsafe {
            &*(core_buf.as_ptr().add(off) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)
        };
        let size = info.Size as usize;
        if size == 0 || off + size > core_buf.len() {
            break;
        }
        let proc = unsafe { &info.Anonymous.Processor };
        if proc.GroupCount >= 1 && proc.GroupMask[0].Group == 0 {
            let mask = proc.GroupMask[0].Mask;
            if mask != 0 {
                let primary_cpu = mask.trailing_zeros() as usize;
                let l3_cache_bytes = l3_regions
                    .iter()
                    .filter(|(c_mask, _)| (*c_mask & mask) != 0)
                    .map(|(_, bytes)| *bytes)
                    .max()
                    .unwrap_or(0);
                cores.push(PhysicalCore {
                    primary_cpu,
                    full_mask: mask,
                    efficiency_class: proc.EfficiencyClass,
                    l3_cache_bytes,
                });
            }
        }
        off += size;
    }
    cores.sort_by_key(|c| c.primary_cpu);
    (!cores.is_empty()).then_some(cores)
}

#[cfg(windows)]
fn query_process_thread_counts(pids: &[u32]) -> HashMap<u32, u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut counts = HashMap::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return counts;
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            if pids.contains(&entry.th32ProcessID) {
                counts.insert(entry.th32ProcessID, entry.cntThreads);
            }
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    counts
}

#[cfg(windows)]
fn pin_roblox_threads_for_pid(pid: u32, plan: &RobloxCorePlan) -> Result<(u32, bool), String> {
    use windows::Win32::Foundation::{CloseHandle, LocalFree};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows::Win32::System::Threading::{
        GetThreadDescription, OpenThread, SetThreadAffinityMask, SetThreadIdealProcessor,
        SetThreadPriority, THREAD_PRIORITY_HIGHEST, THREAD_QUERY_LIMITED_INFORMATION,
        THREAD_SET_INFORMATION,
    };

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
        .map_err(|e| format!("CreateToolhelp32Snapshot(SNAPTHREAD) failed: {e}"))?;

    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };

    let mut total_threads: u32 = 0;
    let mut found_main = false;

    if unsafe { Thread32First(snap, &mut entry) }.is_ok() {
        loop {
            if entry.th32OwnerProcessID == pid {
                total_threads += 1;
                if let Ok(h_thread) = unsafe {
                    OpenThread(
                        THREAD_SET_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
                        false,
                        entry.th32ThreadID,
                    )
                } {
                    let is_main = unsafe {
                        match GetThreadDescription(h_thread) {
                            Ok(desc) => {
                                let matched = !desc.0.is_null()
                                    && desc.to_string().is_ok_and(|name| name == "Main");
                                if !desc.0.is_null() {
                                    let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                                        desc.0.cast(),
                                    )));
                                }
                                matched
                            }
                            Err(_) => false,
                        }
                    };

                    if is_main {
                        found_main = true;
                        unsafe {
                            let _ = SetThreadAffinityMask(h_thread, plan.main_mask);
                            let _ = SetThreadIdealProcessor(h_thread, plan.main_cpu as u32);
                            let _ = SetThreadPriority(h_thread, THREAD_PRIORITY_HIGHEST);
                        }
                    } else {
                        unsafe {
                            let _ = SetThreadAffinityMask(h_thread, plan.worker_mask);
                        }
                    }

                    unsafe {
                        let _ = CloseHandle(h_thread);
                    }
                }
            }
            if unsafe { Thread32Next(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }

    unsafe {
        let _ = CloseHandle(snap);
    }

    if total_threads == 0 {
        return Err("No threads found for Roblox process".into());
    }
    Ok((total_threads, found_main))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_keeps_failed_originals_but_does_not_overwrite_a_later_manual_setting() {
        let mut setting = Some(TemporarySetting {
            original: 7u32,
            applied: 14u32,
        });
        assert!(restore_setting(&mut setting, || Err("Read denied".into()), |_| Ok(())).is_err());
        assert_eq!(setting.as_ref().unwrap().original, 7);
        assert!(restore_setting(&mut setting, || Ok(14), |_| Err("Write denied".into())).is_err());
        assert_eq!(setting.as_ref().unwrap().original, 7);
        restore_setting(
            &mut setting,
            || Ok(14),
            |value| {
                assert_eq!(*value, 7);
                Ok(())
            },
        )
        .unwrap();
        assert!(setting.is_none());
        setting = Some(TemporarySetting {
            original: 7,
            applied: 14,
        });
        restore_setting(
            &mut setting,
            || Ok(3),
            |_| panic!("A manual value must not be overwritten"),
        )
        .unwrap();
        assert!(setting.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn failed_gpu_restore_keeps_the_original_and_shared_references_release_once() {
        let mut manager =
            GameProcessPerformanceManager::new(GameProcessPerformancePolicy::default());
        manager.gpu_preferences.insert(
            "fixture".into(),
            GpuPreferenceSnapshot {
                value_name: "fixture.exe".into(),
                previous_value: Some("GpuPreference=1;".into()),
                applied_value: "GpuPreference=2;".into(),
                ref_count: 2,
            },
        );
        assert!(manager.release_gpu_reference_with("fixture", |_| panic!(
            "A shared preference cannot be restored yet"
        )));
        assert_eq!(manager.gpu_preferences["fixture"].ref_count, 1);
        assert!(
            !manager.release_gpu_reference_with("fixture", |_| Err("Permission denied".into()))
        );
        assert_eq!(
            manager.gpu_preferences["fixture"].previous_value.as_deref(),
            Some("GpuPreference=1;")
        );
        assert_eq!(manager.gpu_preferences["fixture"].ref_count, 1);
        assert!(manager.release_gpu_reference_with("fixture", |_| Ok(())));
        assert!(manager.gpu_preferences.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn runtime_restore_cannot_touch_a_replacement_process_or_retry_failed_apply_on_every_poll() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child = Child(
            crate::hidden_command("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Start-Sleep -Seconds 20",
                ])
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        let mut state = AppliedProcessState::new("powershell.exe".into());
        state.created = Some(process_creation_for_pid(pid).unwrap() ^ 1);
        state.affinity = Some(TemporarySetting {
            original: 0,
            applied: usize::MAX,
        }); // Invalid original exposes a wrong restore.
        let mut manager =
            GameProcessPerformanceManager::new(GameProcessPerformancePolicy::default());
        manager.active_processes.insert(pid, state);
        manager.revert_for_process(pid, "fixture_replaced");
        assert!(manager.active_processes.is_empty());
        // A nonexistent PID cannot be tuned; repeated polls retain one retry
        // deadline instead of spawning repeated topology/registry operations.
        manager.policy.unbind_cpu0 = true;
        let missing = [(u32::MAX, "fixture.exe".to_string())];
        manager.sync_targets(&missing);
        let first = manager.failed_attempts[&u32::MAX].1;
        for _ in 0..20 {
            manager.sync_targets(&missing);
        }
        assert_eq!(manager.failed_attempts[&u32::MAX].1, first);
        manager.sync_targets(&[]);
        assert!(manager.failed_attempts.is_empty());
    }

    fn cpu_set(id: u32, logical_index: u8, efficiency_class: u8) -> CpuSetDescriptor {
        CpuSetDescriptor {
            id,
            group: 0,
            logical_processor_index: logical_index,
            efficiency_class,
            parked: false,
            allocated_to_other_process: false,
        }
    }

    #[test]
    fn select_cpu_set_ids_prefers_performance_cores() {
        let sets = vec![
            cpu_set(10, 0, 0),
            cpu_set(11, 1, 0),
            cpu_set(20, 2, 8),
            cpu_set(21, 3, 8),
        ];

        let selected = select_cpu_set_ids(&sets, true, false);
        assert_eq!(selected, vec![20, 21]);
    }

    #[test]
    fn cpu_selection_respects_allocations_groups_and_available_cores() {
        let mut reserved = cpu_set(1, 1, 10);
        reserved.allocated_to_other_process = true;
        let mut other_group_zero = cpu_set(2, 0, 8);
        other_group_zero.group = 1;
        let mut parked = cpu_set(3, 2, 12);
        parked.parked = true;
        let sets = [
            cpu_set(4, 0, 8),
            other_group_zero,
            reserved,
            parked,
            cpu_set(5, 1, 0),
        ];
        // A core parked at selection time is still a valid target: parking is
        // transient and Roblox must not lose it for the whole session.
        assert_eq!(select_cpu_set_ids(&sets, true, true), vec![3]);
        assert_eq!(select_cpu_set_ids(&sets, false, true), vec![2, 3, 5]);
        assert_eq!(
            select_cpu_set_ids(&[reserved, parked], false, false),
            vec![3]
        );
        assert!(select_cpu_set_ids(&[reserved], false, false).is_empty());
        // If CPU0 is the only fast core, use eligible slower cores rather than
        // silently including CPU0 or a core reserved for another application.
        assert_eq!(
            select_cpu_set_ids(&[cpu_set(4, 0, 8), cpu_set(5, 1, 0)], true, true),
            vec![5]
        );
    }

    #[cfg(windows)]
    fn cpu_record(id: u32, group: u16, index: u8, class: u8, flags: u8) -> [u8; 32] {
        let mut record = [0; 32];
        record[0..4].copy_from_slice(&32u32.to_le_bytes());
        record[8..12].copy_from_slice(&id.to_le_bytes());
        record[12..14].copy_from_slice(&group.to_le_bytes());
        record[14] = index;
        record[18] = class;
        record[19] = flags;
        record
    }

    #[cfg(windows)]
    #[test]
    fn cpu_records_keep_allocation_and_group_metadata_and_reject_partial_records() {
        let buffer = [
            cpu_record(10, 0, 1, 8, 0x02),
            cpu_record(20, 1, 0, 10, 0x06),
        ]
        .concat();
        let records = parse_cpu_set_buffer(&buffer);
        assert!(records[0].allocated_to_other_process);
        assert!(!records[1].allocated_to_other_process);
        assert_eq!(records[1].group, 1);
        assert_eq!(select_cpu_set_ids(&records, true, true), vec![20]);
        for length in 0..32 {
            assert!(parse_cpu_set_buffer(&buffer[..length]).is_empty());
        }
        let mut corrupt = cpu_record(30, 0, 0, 0, 0);
        corrupt[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_cpu_set_buffer(&corrupt).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn unreadable_original_cpu_sets_cannot_apply_and_api_lengths_are_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use windows::Win32::Foundation::HANDLE;
        static SET_CALLS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "system" fn topology(
            out: *mut std::ffi::c_void,
            length: u32,
            needed: *mut u32,
            _process: HANDLE,
            _flags: u32,
        ) -> i32 {
            let record = cpu_record(20, 0, 1, 8, 0);
            unsafe {
                *needed = record.len() as u32;
                if out.is_null() || length < record.len() as u32 {
                    return 0;
                }
                std::ptr::copy_nonoverlapping(record.as_ptr(), out.cast::<u8>(), record.len());
            }
            1
        }
        unsafe extern "system" fn failed_original(
            _process: HANDLE,
            _ids: *mut u32,
            _count: u32,
            needed: *mut u32,
        ) -> i32 {
            unsafe {
                *needed = 0;
            }
            0
        }
        unsafe extern "system" fn set(_process: HANDLE, _ids: *const u32, _count: u32) -> i32 {
            SET_CALLS.fetch_add(1, Ordering::SeqCst);
            1
        }
        unsafe extern "system" fn huge_topology(
            _out: *mut std::ffi::c_void,
            _length: u32,
            needed: *mut u32,
            _process: HANDLE,
            _flags: u32,
        ) -> i32 {
            unsafe {
                *needed = u32::MAX;
            }
            0
        }
        unsafe extern "system" fn huge_original(
            _process: HANDLE,
            _ids: *mut u32,
            _count: u32,
            needed: *mut u32,
        ) -> i32 {
            unsafe {
                *needed = u32::MAX;
            }
            0
        }
        let api = CpuSetApi {
            get_system_cpu_set_information: topology,
            get_process_default_cpu_sets: failed_original,
            set_process_default_cpu_sets: set,
        };
        let manager = GameProcessPerformanceManager::new(GameProcessPerformancePolicy {
            prefer_performance_cores: true,
            ..Default::default()
        });
        let mut state = AppliedProcessState::new("fixture.exe".into());
        assert!(
            manager
                .try_apply_cpu_sets_policy_with_api(api, 1, HANDLE::default(), &mut state)
                .is_err()
        );
        assert_eq!(SET_CALLS.load(Ordering::SeqCst), 0);
        assert!(state.cpu_sets.is_none());
        assert!(
            query_system_cpu_sets(
                CpuSetApi {
                    get_system_cpu_set_information: huge_topology,
                    ..api
                },
                HANDLE::default()
            )
            .is_err()
        );
        assert!(
            get_process_default_cpu_sets(
                CpuSetApi {
                    get_process_default_cpu_sets: huge_original,
                    ..api
                },
                HANDLE::default()
            )
            .is_err()
        );
    }

    #[test]
    fn select_cpu_set_ids_excludes_cpu0() {
        let sets = vec![cpu_set(100, 0, 0), cpu_set(101, 1, 0), cpu_set(102, 2, 0)];
        let selected = select_cpu_set_ids(&sets, false, true);
        assert_eq!(selected, vec![101, 102]);
    }

    #[test]
    fn select_cpu_set_ids_handles_single_cpu_when_cpu0_unbind_enabled() {
        let sets = vec![cpu_set(100, 0, 0)];
        let selected = select_cpu_set_ids(&sets, false, true);
        assert!(selected.is_empty());
    }

    #[test]
    fn compute_affinity_mask_without_cpu0_removes_cpu0_when_possible() {
        // CPUs 0,1,2 enabled
        let mask = 0b0111usize;
        assert_eq!(compute_affinity_mask_without_cpu0(mask), 0b0110usize);
    }

    #[test]
    fn compute_affinity_mask_without_cpu0_keeps_single_cpu_system() {
        let mask = 0b0001usize;
        assert_eq!(compute_affinity_mask_without_cpu0(mask), mask);
    }

    #[test]
    fn policy_from_settings_maps_all_flags() {
        let settings = GameProcessPerformanceSettings {
            high_performance_gpu_binding: true,
            prefer_performance_cores: true,
            unbind_cpu0: false,
        };

        let policy = GameProcessPerformancePolicy::from(settings);
        assert!(policy.high_performance_gpu_binding);
        assert!(policy.prefer_performance_cores);
        assert!(!policy.unbind_cpu0);
        assert!(policy.is_enabled());
    }

    #[test]
    fn roblox_core_plan_prefers_vcache_ccd_and_isolates_main_smt_sibling() {
        // Simulated AMD 7950X3D: 8 physical cores on 96 MiB V-Cache CCD0 (CPUs 0..15)
        // + 8 physical cores on 32 MiB CCD1 (CPUs 16..31).
        let mut cores = Vec::new();
        for i in 0..8usize {
            let p = i * 2;
            cores.push(PhysicalCore {
                primary_cpu: p,
                full_mask: (1usize << p) | (1usize << (p + 1)),
                efficiency_class: 0,
                l3_cache_bytes: 96 * 1024 * 1024,
            });
        }
        for i in 8..16usize {
            let p = i * 2;
            cores.push(PhysicalCore {
                primary_cpu: p,
                full_mask: (1usize << p) | (1usize << (p + 1)),
                efficiency_class: 0,
                l3_cache_bytes: 32 * 1024 * 1024,
            });
        }

        let plan = plan_roblox_cores(&cores).expect("16-core X3D plan");
        assert_eq!(plan.main_cpu, 2, "Main should sit on non-CPU0 V-Cache core");
        assert_eq!(plan.main_mask, 1usize << 2);
        // Main SMT sibling (CPU 3) must NOT appear in main_mask or worker_mask.
        assert_eq!(plan.worker_mask & (1usize << 3), 0);
        // Workers must be physical-only (even bits on CCD0) and never overlap Main or CCD1.
        assert_eq!(plan.worker_mask & plan.main_mask, 0);
        assert_eq!(
            plan.worker_mask & 0xAAAA_AAAA,
            0,
            "no SMT siblings for workers"
        );
        assert_eq!(
            plan.worker_mask & !0xFFFFusize,
            0,
            "workers stay on V-Cache CCD0"
        );
        // Quarantine uses non-V-Cache CCD1 cores.
        assert_ne!(plan.quarantine_mask & !0xFFFFusize, 0);
        assert_eq!(
            plan.quarantine_mask & (plan.main_mask | plan.worker_mask),
            0
        );
    }

    #[test]
    fn roblox_core_plan_prefers_intel_p_cores_and_quarantines_to_e_cores() {
        let mut cores = Vec::new();
        for i in 0..6usize {
            let p = i * 2;
            cores.push(PhysicalCore {
                primary_cpu: p,
                full_mask: (1usize << p) | (1usize << (p + 1)),
                efficiency_class: 1,
                l3_cache_bytes: 30 * 1024 * 1024,
            });
        }
        for cpu in 12..20usize {
            cores.push(PhysicalCore {
                primary_cpu: cpu,
                full_mask: 1usize << cpu,
                efficiency_class: 0,
                l3_cache_bytes: 30 * 1024 * 1024,
            });
        }

        let plan = plan_roblox_cores(&cores).expect("Intel hybrid plan");
        assert_eq!(plan.main_cpu, 2);
        assert_eq!(plan.worker_mask & !0xFFFusize, 0, "workers stay on P-cores");
        assert_eq!(
            plan.quarantine_mask & 0xFFFusize,
            0,
            "quarantine uses E-cores"
        );
    }

    #[test]
    fn repin_threshold_and_quarantine_exclusions_behave_safely() {
        assert!(should_repin_roblox_threads(None, None, 20));
        assert!(!should_repin_roblox_threads(
            Some(20),
            Some(std::time::Duration::from_secs(5)),
            30
        ));
        assert!(!should_repin_roblox_threads(
            Some(20),
            Some(std::time::Duration::from_secs(20)),
            25
        ));
        assert!(should_repin_roblox_threads(
            Some(20),
            Some(std::time::Duration::from_secs(15)),
            26
        ));

        assert!(is_quarantine_background_app("chrome.exe"));
        assert!(is_quarantine_background_app("Discord.exe"));
        assert!(!is_quarantine_background_app("dwm.exe"));
        assert!(!is_quarantine_background_app("RobloxPlayerBeta.exe"));
    }
}
