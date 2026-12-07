use super::*;

#[test]
fn passthrough_errors_are_bounded_per_direction_and_success_resets_the_streak() {
    let mut outbound = PassthroughSendHealth::default();
    let mut inbound = PassthroughSendHealth::default();
    assert!(
        outbound
            .forward("adapter", 64, false, || Err("owned failure"))
            .is_ok()
    );
    assert_eq!(outbound.consecutive_errors, 1);
    assert!(
        inbound
            .forward("Windows stack", 64, false, || Ok::<(), &str>(()))
            .is_ok()
    );
    assert_eq!(
        outbound.consecutive_errors, 1,
        "the opposite direction must not hide failure"
    );
    outbound
        .forward::<&str>("adapter", 0, false, || panic!("empty batch must not send"))
        .unwrap();
    let drained = std::cell::Cell::new(false);
    outbound
        .forward("adapter", 64, true, || {
            drained.set(true);
            Err("owned driver-close race")
        })
        .unwrap();
    assert!(
        drained.get(),
        "orderly shutdown still attempts to drain captured traffic"
    );
    assert_eq!(
        outbound.consecutive_errors, 1,
        "an empty batch or failed shutdown drain cannot claim recovery"
    );
    outbound
        .forward("adapter", 64, false, || Ok::<(), &str>(()))
        .unwrap();
    assert_eq!(outbound.consecutive_errors, 0);
    assert_eq!(outbound.total_errors, 1);
    let at = std::time::Instant::now();
    for _ in 0..100 {
        assert!(
            outbound
                .forward_with_clock("adapter", 64, false, || Err("owned failure"), || at)
                .is_ok()
        );
    }
    let error = outbound
        .forward_with_clock(
            "adapter",
            64,
            false,
            || Err("owned native error"),
            || at + PASSTHROUGH_SEND_FAILURE_GRACE,
        )
        .unwrap_err();
    assert!(
        matches!(error, VpnError::PacketForwardingFailed(ref detail) if detail.contains("adapter") && detail.contains("owned native error"))
    );
    assert_eq!(inbound.consecutive_errors, 0);
}

#[test]
fn missing_worker_adapter_reports_failure_instead_of_silently_dropping_each_packet() {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    let mut snapshot = super::WorkerAdapterSnapshot::new(|| Ok(vec!["old-adapter"])).unwrap();
    assert_eq!(
        snapshot.select(
            |name| *name == "selected-adapter",
            || Ok(vec!["old-adapter", "selected-adapter"]),
            "selected-adapter"
        ),
        Ok(1)
    );
    assert_eq!(
        snapshot.select(
            |name| *name == "selected-adapter",
            || panic!("do not refresh a working snapshot"),
            "selected-adapter"
        ),
        Ok(1)
    );
    assert!(
        snapshot
            .select(
                |name| *name == "missing-adapter",
                || panic!("one refresh only"),
                "missing-adapter"
            )
            .is_err()
    );
    let stop = AtomicBool::new(false);
    let cause = AtomicU8::new(0);
    let processed = std::cell::Cell::new(false);
    super::supervise_network_worker("owned adapter fixture", &stop, &cause, || {
        let mut snapshot = super::WorkerAdapterSnapshot::new(|| Ok(vec!["old-adapter"]))?;
        snapshot.select(
            |name| *name == "new-adapter",
            || Ok(vec!["other-adapter"]),
            "new-adapter",
        )?;
        processed.set(true);
        Ok(())
    });
    assert!(
        !processed.get(),
        "missing adapter traffic must not be processed"
    );
    assert_eq!(
        super::WorkerPanicCause::from_u8(cause.load(Ordering::Acquire)),
        Some(super::WorkerPanicCause::InternalThreadFailed)
    );
}

#[test]
fn initial_worker_enumeration_error_uses_the_same_single_retry_budget() {
    let mut calls = 0;
    let mut snapshot = super::WorkerAdapterSnapshot::new(|| {
        calls += 1;
        if calls == 1 {
            Err("owned transient error".into())
        } else {
            Ok(vec!["selected"])
        }
    })
    .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(
        snapshot.select(
            |name| *name == "selected",
            || panic!("already retried"),
            "selected"
        ),
        Ok(0)
    );
    assert!(
        snapshot
            .select(
                |name| *name == "missing",
                || panic!("already retried"),
                "missing"
            )
            .is_err()
    );
    let mut failures = 0;
    assert!(
        super::WorkerAdapterSnapshot::<&str>::new(|| {
            failures += 1;
            Err("owned persistent error".into())
        })
        .is_err()
    );
    assert_eq!(failures, 2);
}

#[test]
fn passthrough_requires_both_failure_count_and_elapsed_time_and_resets_both() {
    let at = std::time::Instant::now();
    let mut health = PassthroughSendHealth::default();
    for step in 0..2 {
        health
            .forward_with_clock(
                "adapter",
                1,
                false,
                || Err("fixture"),
                || at + PASSTHROUGH_SEND_FAILURE_GRACE * step,
            )
            .unwrap();
    }
    // A real success after the grace window ends the entire old streak.
    health
        .forward_with_clock(
            "adapter",
            1,
            false,
            || Ok::<(), &str>(()),
            || panic!("success must not read the clock"),
        )
        .unwrap();
    assert!(health.first_error_at.is_none());
    let new_start = at + PASSTHROUGH_SEND_FAILURE_GRACE * 3;
    for _ in 0..PASSTHROUGH_SEND_FAILURE_LIMIT {
        health
            .forward_with_clock("adapter", 1, false, || Err("fixture"), || new_start)
            .unwrap();
    }
    assert!(
        health
            .forward_with_clock(
                "adapter",
                1,
                false,
                || Err("fixture"),
                || new_start + PASSTHROUGH_SEND_FAILURE_GRACE
            )
            .is_err()
    );
}

#[test]
fn repeated_health_windows_cannot_reenable_unbounded_relay_failure_logs() {
    let mut lifetime_failures = 0;
    let mut health_window_failures = 0;
    let mut warnings = 0;
    for _ in 0..1_000_000 {
        health_window_failures += 1;
        warnings += usize::from(super::sample_forward_failure(&mut lifetime_failures));
        if health_window_failures == 100 {
            health_window_failures = 0;
        }
    }
    assert_eq!(lifetime_failures, 1_000_000);
    assert!(
        warnings <= 25,
        "persistent failure generated {warnings} warning opportunities"
    );
}

#[test]
fn shared_tcp_port_does_not_inherit_the_last_programs_identity() {
    let local_ip = std::net::Ipv4Addr::new(10, 0, 0, 20);
    let game = std::net::Ipv4Addr::new(128, 116, 47, 3);
    let other = std::net::Ipv4Addr::new(1, 1, 1, 1);
    let mut rows = [(game, 443, 111), (other, 443, 222), (game, 80, 333)];
    for _ in 0..2 {
        let mut connections = ahash::AHashMap::new();
        for (remote, port, pid) in rows {
            super::record_tcp_connection_owner(
                &mut connections,
                local_ip,
                55000,
                remote,
                port,
                pid,
            );
        }
        let mut snapshot = super::ProcessSnapshot::empty(ahash::AHashSet::new());
        snapshot.connections = connections;
        snapshot.tunnel_pids.insert(111);
        assert_eq!(snapshot.connections.len(), 3);
        assert!(snapshot.should_tunnel_flow(local_ip, 55000, super::Protocol::Tcp, game, 443));
        assert!(!snapshot.should_tunnel_flow(local_ip, 55000, super::Protocol::Tcp, other, 443));
        assert!(!snapshot.should_tunnel_flow(local_ip, 55000, super::Protocol::Tcp, game, 80));
        // A new connection absent from this snapshot must not inherit
        // the known Roblox owner's local port while refresh is pending.
        assert!(!snapshot.should_tunnel_flow(local_ip, 55000, super::Protocol::Tcp, game, 8080));
        rows.reverse();
    }
}

#[cfg(windows)]
#[test]
fn native_tcp_owner_lookup_matches_both_endpoints_not_table_order() {
    use windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID;
    let local = std::net::Ipv4Addr::new(10, 0, 0, 20);
    let remote = std::net::Ipv4Addr::new(128, 116, 47, 3);
    let row = MIB_TCPROW_OWNER_PID {
        dwLocalAddr: u32::from_ne_bytes(local.octets()),
        dwLocalPort: 55000u16.to_be() as u32,
        dwRemoteAddr: u32::from_ne_bytes(remote.octets()),
        dwRemotePort: 443u16.to_be() as u32,
        dwOwningPid: 111,
        ..Default::default()
    };
    let mut rows = vec![
        MIB_TCPROW_OWNER_PID {
            dwRemoteAddr: u32::from_ne_bytes([1, 1, 1, 1]),
            dwOwningPid: 222,
            ..row
        },
        MIB_TCPROW_OWNER_PID {
            dwRemotePort: 80u16.to_be() as u32,
            dwOwningPid: 333,
            ..row
        },
        MIB_TCPROW_OWNER_PID {
            dwLocalPort: 55001u16.to_be() as u32,
            dwOwningPid: 444,
            ..row
        },
        MIB_TCPROW_OWNER_PID {
            dwLocalAddr: u32::from_ne_bytes([10, 0, 0, 21]),
            dwOwningPid: 555,
            ..row
        },
        MIB_TCPROW_OWNER_PID {
            dwOwningPid: 0,
            ..row
        },
        row,
    ];
    for _ in 0..2 {
        let matches: Vec<_> = rows
            .iter()
            .filter_map(|entry| super::tcp_row_owner_for_flow(entry, local, 55000, remote, 443))
            .collect();
        assert_eq!(matches, vec![111]);
        rows.reverse();
    }
    let packet = build_ipv4_frame(6, local, remote, 55000, 443);
    assert_eq!(
        super::tcp_packet_remote_endpoint(&packet),
        Some((remote, 443))
    );
    assert!(super::tcp_packet_remote_endpoint(&packet[..packet.len().min(36)]).is_none());
}

#[test]
fn packet_worker_failures_reach_the_connection_monitor() {
    use super::{AtomicBool, AtomicU8, Ordering, WorkerPanicCause, supervise_network_worker};
    for outcome in 0..3 {
        let failed = Arc::new(AtomicU8::new(0));
        let reported = failed.clone();
        // Exercise the actual thread wrapper, without opening the network
        // driver: startup error, panic and an unexpected normal exit.
        std::thread::spawn(move || {
            supervise_network_worker(
                "Packet worker fixture",
                &AtomicBool::new(false),
                &reported,
                || match outcome {
                    0 => Err("fixture driver handle unavailable".into()),
                    1 => panic!("fixture worker panic"),
                    _ => Ok(()),
                },
            );
        })
        .join()
        .unwrap();
        assert_eq!(
            WorkerPanicCause::from_u8(failed.load(Ordering::Acquire)),
            Some(WorkerPanicCause::InternalThreadFailed)
        );
    }
}

#[test]
fn requested_worker_stop_is_clean_and_prior_failure_is_preserved() {
    use super::{AtomicBool, AtomicU8, Ordering, WorkerPanicCause, supervise_network_worker};
    let stop = AtomicBool::new(false);
    let failure = AtomicU8::new(0);
    supervise_network_worker("Packet worker fixture", &stop, &failure, || {
        stop.store(true, Ordering::Release);
        Ok(())
    });
    assert_eq!(failure.load(Ordering::Acquire), 0);
    failure.store(
        WorkerPanicCause::ReaderHandleLost.as_u8(),
        Ordering::Release,
    );
    supervise_network_worker("Refresher fixture", &stop, &failure, || {
        Err("secondary failure".into())
    });
    assert_eq!(
        WorkerPanicCause::from_u8(failure.load(Ordering::Acquire)),
        Some(WorkerPanicCause::ReaderHandleLost)
    );
}

#[test]
fn restart_cannot_revive_a_worker_that_has_not_finished_stopping() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use std::time::{Duration, Instant};
    let stop = Arc::new(AtomicBool::new(true));
    let previous_stop = stop.clone();
    let (ready, started) = mpsc::channel();
    let (release, stalled) = mpsc::channel();
    let (observed, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready.send(()).unwrap();
        let _ = stalled.recv();
        observed
            .send(previous_stop.load(Ordering::Acquire))
            .unwrap();
    });
    started.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(!super::join_with_timeout(worker, "Stalled-fixture"));
    let (release_second, stalled_second) = mpsc::channel();
    let (observed_second, second_result) = mpsc::channel();
    let second_stop = stop.clone();
    // Represent another timed-out worker without spending a second
    // three-second join budget in this regression.
    super::STOPPING_THREADS
        .lock()
        .push(std::thread::spawn(move || {
            let _ = stalled_second.recv();
            let _ = observed_second.send(second_stop.load(Ordering::Acquire));
        }));
    let restart = super::prepare_worker_start(&stop);
    let still_stopping = stop.load(Ordering::Acquire);
    let marker_cleared = std::cell::Cell::new(false);
    assert!(!super::finish_tunnel_mode_cleanup(true, || marker_cleared.set(true)));
    assert!(
        !marker_cleared.get(),
        "a mode snapshot erased recovery while a worker could still change it"
    );
    release.send(()).unwrap();
    let old_worker_saw_stop = result.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(
        restart.is_err(),
        "a replacement was admitted while its predecessor was still running"
    );
    assert!(
        still_stopping && old_worker_saw_stop,
        "restart revived the old session's worker"
    );
    assert!(
        super::prepare_worker_start(&stop).is_err(),
        "one finished worker hid another still stopping"
    );
    release_second.send(()).unwrap();
    assert!(second_result.recv_timeout(Duration::from_secs(3)).unwrap());
    // Once its real exit is observed, retry must work without requiring
    // an app restart or keeping a permanent leaked-thread lockout.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if super::prepare_worker_start(&stop).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "finished worker stranded future connections"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!stop.load(Ordering::Acquire));
    assert!(!super::finish_tunnel_mode_cleanup(false, || marker_cleared.set(true)));
    assert!(!marker_cleared.get());
    assert!(super::finish_tunnel_mode_cleanup(true, || marker_cleared.set(true)));
    assert!(marker_cleared.get());
}

#[test]
fn reader_wakes_quickly_only_while_cloud_packets_are_held() {
    assert_eq!(super::reader_wait_timeout_ms(false), 100);
    assert!(super::reader_wait_timeout_ms(true) <= 10);
}

#[test]
fn binding_preflight_timeout_cannot_request_adapter_choice_or_recommend_a_down_adapter() {
    use super::{
        BindingCandidateInfo, BindingPreflightInfo, VpnError, validated_binding_preflight,
    };
    let candidate = BindingCandidateInfo {
        guid: "owned-guid".into(),
        friendly_name: "Wi-Fi Direct".into(),
        description: String::new(),
        if_index: Some(2),
        is_up: false,
        is_default_route: false,
        kind: "wifi".into(),
        stage: "smart_auto".into(),
        reason: String::new(),
        score: 1000,
    };
    let info = BindingPreflightInfo {
        status: "ambiguous".into(),
        reason: "previous uncertainty".into(),
        network_signature: "owned".into(),
        route_resolution_source: "fixture".into(),
        route_resolution_target_ip: None,
        resolved_if_index: Some(1),
        recommended_guid: Some(candidate.guid.clone()),
        cached_override_used: false,
        binding_stage: None,
        candidates: vec![candidate],
    };
    let timeout = Err(VpnError::SplitTunnel(
        "PowerShell timed out after 15s.".into(),
    ));
    let checked = validated_binding_preflight(info.clone(), &timeout);
    assert_eq!(checked.status, "unrecoverable");
    assert!(checked.reason.contains("try Connect again"));
    assert!(checked.recommended_guid.is_none());

    let actual_ambiguity = Err(VpnError::SplitTunnel("multiple active underlays".into()));
    let checked = validated_binding_preflight(info.clone(), &actual_ambiguity);
    assert_eq!(checked.status, "ambiguous");
    assert!(checked.recommended_guid.is_none());
    let mut up = info;
    up.candidates[0].is_up = true;
    assert_eq!(
        validated_binding_preflight(up, &actual_ambiguity)
            .recommended_guid
            .as_deref(),
        Some("owned-guid")
    );
}

#[test]
fn ip_helper_storage_is_aligned_and_route_rows_fit_the_returned_bytes() {
    use std::mem::{align_of, offset_of, size_of, size_of_val};
    use windows::Win32::NetworkManagement::IpHelper::{
        IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_INFO, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
    };

    for bytes in [0, 1, 17, 15_000] {
        for storage in [
            super::ip_helper_storage::<IP_ADAPTER_ADDRESSES_LH>(bytes),
            super::ip_helper_storage::<IP_ADAPTER_INFO>(bytes),
            super::ip_helper_storage::<MIB_IPFORWARDTABLE>(bytes),
        ] {
            assert_eq!(storage.as_ptr() as usize % align_of::<u64>(), 0);
            assert!(size_of_val(storage.as_slice()) >= bytes as usize);
            assert!(storage.iter().all(|word| *word == 0));
        }
    }

    let offset = offset_of!(MIB_IPFORWARDTABLE, table);
    let bytes = offset + 2 * size_of::<MIB_IPFORWARDROW>();
    let mut storage = super::ip_helper_storage::<MIB_IPFORWARDTABLE>(bytes as u32);
    let table = storage.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>();
    unsafe {
        (*table).dwNumEntries = 2;
        let rows = storage
            .as_mut_ptr()
            .cast::<u8>()
            .add(offset)
            .cast::<MIB_IPFORWARDROW>();
        (*rows).dwForwardIfIndex = 7;
        (*rows.add(1)).dwForwardIfIndex = 9;
    }
    let rows = super::route_table_rows(&storage, bytes).unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.dwForwardIfIndex)
            .collect::<Vec<_>>(),
        vec![7, 9]
    );
    assert!(super::route_table_rows(&storage, bytes - 1).is_none());
    assert!(super::route_table_rows(&storage, offset - 1).is_none());
    assert!(super::route_table_rows(&storage, usize::MAX).is_none());
    assert!(super::route_table_rows(&[], bytes).is_none());
    unsafe {
        (*storage.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>()).dwNumEntries = u32::MAX;
    }
    assert!(super::route_table_rows(&storage, bytes).is_none());
    unsafe {
        (*storage.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>()).dwNumEntries = 0;
    }
    assert!(
        super::route_table_rows(&storage, offset)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn binding_command_drains_chatty_output_before_waiting_for_exit() {
    let output = super::ParallelInterceptor::run_powershell_with_timeout_capture(
        "1..3000 | ForEach-Object { [Console]::Out.WriteLine(('x' * 80)); [Console]::Error.WriteLine(('e' * 20)) }",
        20,
    );
    assert!(output.success, "{}", output.stderr);
    assert!(!output.timed_out);
    assert!(output.stdout.len() > 200_000);
    assert!(output.stderr.len() > 50_000);
}

#[test]
fn binding_command_deadline_returns_a_timeout_and_preserves_exit_codes() {
    let stalled = super::ParallelInterceptor::run_powershell_with_timeout_capture(
        "Start-Sleep -Seconds 8",
        1,
    );
    assert!(stalled.timed_out);
    assert!(!stalled.success);
    assert_eq!(stalled.exit_code, None);
    let exited = super::ParallelInterceptor::run_command_with_timeout_capture(
        "cmd",
        &["/C", "exit /b 42"],
        5,
    );
    assert_eq!(exited.exit_code, Some(42));
    assert!(!exited.success);
    assert!(!exited.timed_out);
}
#[test]
fn relay_support_logs_transitions_without_repeating_unchanged_health() {
    use crate::vpn::udp_relay::RelayHealthState::{Dead, Healthy, Stale};
    assert!(super::should_log_relay_support(None, Healthy));
    for seconds in [0, 5, 30, 59] {
        assert!(!super::should_log_relay_support(
            Some((seconds, Healthy)),
            Healthy
        ));
    }
    assert!(super::should_log_relay_support(
        Some((60, Healthy)),
        Healthy
    ));
    assert!(super::should_log_relay_support(Some((5, Healthy)), Stale));
    assert!(super::should_log_relay_support(Some((5, Stale)), Dead));
    assert!(super::should_log_relay_support(Some((5, Dead)), Healthy));
}

#[test]
fn connection_name_refresh_deduplicates_even_failed_lookups() {
    let connections = ahash::AHashMap::from_iter([
        (
            ConnectionKey::new(Ipv4Addr::LOCALHOST, 123, Protocol::Tcp),
            10,
        ),
        (
            ConnectionKey::new(Ipv4Addr::LOCALHOST, 124, Protocol::Tcp),
            10,
        ),
        (
            ConnectionKey::new(Ipv4Addr::LOCALHOST, 125, Protocol::Udp),
            20,
        ),
    ]);
    let mut calls = Vec::new();
    let names = collect_connection_pid_names(&connections, |pid| {
        calls.push(pid);
        (pid == 20).then(|| "RobloxPlayerBeta.exe".to_string())
    });
    calls.sort();
    assert_eq!(calls, vec![10, 20]);
    assert_eq!(names.len(), 1);
    assert_eq!(names[&20], "RobloxPlayerBeta.exe");
}

#[test]
fn connection_name_refresh_does_not_reuse_an_old_tunnel_owner() {
    let connections = ahash::AHashMap::from_iter([(
        ConnectionKey::new(Ipv4Addr::LOCALHOST, 123, Protocol::Tcp),
        10,
    )]);
    let first = collect_connection_pid_names(&connections, |_| Some("RobloxPlayerBeta.exe".into()));
    let reused = collect_connection_pid_names(&connections, |_| Some("other.exe".into()));
    let gone = collect_connection_pid_names(&connections, |_| None);
    assert_eq!(first[&10], "RobloxPlayerBeta.exe");
    assert_eq!(reused[&10], "other.exe");
    assert!(gone.is_empty());
}

#[cfg(windows)]
#[test]
#[ignore = "Read-only local timing diagnostic, no driver or network changes"]
fn measure_connection_owner_refresh_cost() {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut system = System::new();
    let pids = [sysinfo::Pid::from_u32(std::process::id())];
    let start = Instant::now();
    for _ in 0..100 {
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pids),
            true,
            ProcessRefreshKind::new().with_exe(UpdateKind::Always),
        );
    }
    let old = start.elapsed();
    let expected = std::env::current_exe()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let start = Instant::now();
    for _ in 0..100 {
        assert_eq!(
            lookup_process_name_by_pid(std::process::id()).as_deref(),
            Some(expected.as_str())
        );
    }
    eprintln!(
        "100 owner refreshes (one PID): sysinfo={old:?}, native={:?}",
        start.elapsed()
    );
}

// Submodule tests already have `use super::*;` at file scope.
// Tests use AHashMap/AHashSet to match the production ProcessSnapshot types
use ahash::AHashMap as HashMap;
use ahash::AHashSet as HashSet;

// Shared with hosts.rs tests: every test touching the process-global
// bootstrap IP sets must serialize on the same lock, across modules.
use crate::roblox_proxy::hosts::BOOTSTRAP_IP_TEST_LOCK as BOOTSTRAP_ROUTE_IP_TEST_LOCK;

/// A check that never answered must not condemn the adapter.
///
/// From a real machine: every `powershell` call took longer than the 15s
/// deadline, 183 of them across three days. The pre-enumeration check on
/// the user's real Wi-Fi adapter timed out, the timeout was read as a
/// binding fault, the route owner was ruled out, and selection fell through
/// to a Windows virtual adapter that was administratively down. Ten failed
/// connects on a machine whose network was fine.
#[test]
fn a_timed_out_binding_check_does_not_rule_out_the_adapter() {
    let timeout = VpnError::SplitTunnel(
        "Failed to check WinpkFilter binding on adapter 'Wi-Fi': PowerShell timed out after 15s."
            .to_string(),
    );

    assert!(
        ParallelInterceptor::should_try_route_owner_fallback_after_binding_check(Some(&timeout)),
        "a check that did not run must not veto the adapter carrying the default route"
    );
}

/// A real fault still rules the adapter out.
///
/// The point of the change is to separate "unknown" from "bad", so "bad"
/// has to keep behaving like bad or the guard is gone entirely.
#[test]
fn a_genuine_binding_fault_still_counts() {
    let unknown_failure =
        VpnError::SplitTunnel("Get-NetAdapterBinding: Access is denied.".to_string());

    assert!(
        !ParallelInterceptor::should_try_route_owner_fallback_after_binding_check(Some(
            &unknown_failure
        )),
        "a failure that is not a timeout and not a known binding fault stays fatal"
    );
}

/// The driver outranks PowerShell, including when PowerShell says nothing.
///
/// NDISRD having enumerated the adapter as TCP/IP-bound is first-hand
/// evidence. A contradicted check was already survivable; a check that
/// failed to run used to be fatal, which was exactly backwards.
#[test]
fn the_driver_outranks_a_check_that_did_not_answer() {
    let timeout = "PowerShell timed out after 15s.";
    let missing = "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter 'Wi-Fi'";

    assert!(ParallelInterceptor::should_soft_accept_binding_validation_failure(timeout, true));
    assert!(ParallelInterceptor::should_soft_accept_binding_validation_failure(missing, true));

    // Without the driver's own sighting there is nothing to prefer over
    // the check, so neither is waved through.
    assert!(!ParallelInterceptor::should_soft_accept_binding_validation_failure(timeout, false));
    assert!(!ParallelInterceptor::should_soft_accept_binding_validation_failure(missing, false));
}

/// Only a timeout reads as a timeout.
#[test]
fn timeout_detection_does_not_catch_ordinary_failures() {
    assert!(ParallelInterceptor::is_binding_check_timeout(
        "PowerShell timed out after 15s."
    ));
    assert!(!ParallelInterceptor::is_binding_check_timeout(
        "nt_ndisrd is not bound to adapter 'Wi-Fi'"
    ));
    assert!(!ParallelInterceptor::is_binding_check_timeout(""));
}

/// Machine-wide CPU must be busy-out-of-total, not kernel plus user.
///
/// Windows counts idle time inside the kernel figure, so adding kernel to
/// user and calling it busy reports a machine as permanently pegged, which
/// would make every frame rate report look like saturation.
#[cfg(windows)]
#[test]
fn system_cpu_is_busy_out_of_total() {
    let (busy, total) = system_cpu_time_100ns().expect("windows reports system times");
    // Strictly less: every machine has accumulated some idle since boot,
    // so equality means idle is being charged as work. This is exactly
    // what kernel+user would produce, which is the mistake to catch.
    assert!(
        busy < total,
        "busy {busy} is not below total {total}, so idle is being counted as work"
    );

    std::thread::sleep(std::time::Duration::from_millis(120));
    let (busy_later, total_later) = system_cpu_time_100ns().unwrap();

    assert!(
        total_later > total,
        "total CPU time must advance with wall clock"
    );
    assert!(busy_later >= busy, "busy time must never go backwards");
    // Idle counts toward total, so a mostly idle machine still accumulates
    // total far faster than busy. If these advanced in lockstep, idle is
    // being charged as work.
    let busy_share = (busy_later - busy) as f64 / (total_later - total).max(1) as f64;
    assert!(
        (0.0..=1.0).contains(&busy_share),
        "busy share of {busy_share} is not a fraction, the arithmetic is wrong"
    );
}

#[cfg(windows)]
#[test]
fn thread_cpu_time_advances_only_when_the_thread_works() {
    // The number this reports is what a frame rate complaint will be
    // judged on, so it has to measure this thread's own work: not wall
    // clock, and not the whole machine.
    let start = thread_cpu_time_100ns().expect("windows reports thread CPU time");

    let idle_before = thread_cpu_time_100ns().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(120));
    let idle_after = thread_cpu_time_100ns().unwrap();
    let idle_cost = idle_after - idle_before;
    // 120ms asleep is 1_200_000 units of wall clock. Sleeping must not
    // read as busy, or every worker would look pinned at 100%.
    assert!(
        idle_cost < 600_000,
        "sleeping charged {idle_cost} units of CPU, so this is measuring wall clock"
    );

    // Spin until the work itself has been charged, not for a fixed wall
    // time. On a loaded machine this thread can be off the CPU for most of
    // a 120ms window, and Windows only updates the figure every clock tick
    // (about 15ms), so a fixed window sometimes charged nothing and the
    // test failed without anything being wrong. The wall limit only stops
    // a broken clock from hanging the suite.
    let busy_before = thread_cpu_time_100ns().unwrap();
    let give_up = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut sink = 0u64;
    while thread_cpu_time_100ns().unwrap() - busy_before <= idle_cost.max(300_000)
        && std::time::Instant::now() < give_up
    {
        for _ in 0..10_000 {
            sink = sink.wrapping_add(1);
        }
        std::hint::black_box(sink);
    }
    let busy_cost = thread_cpu_time_100ns().unwrap() - busy_before;

    assert!(
        busy_cost > idle_cost,
        "spinning ({busy_cost}) must cost more CPU than sleeping ({idle_cost})"
    );
    assert!(
        thread_cpu_time_100ns().unwrap() >= start,
        "thread CPU time must not go backwards"
    );
}

fn build_ipv4_frame(
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    // Minimal Ethernet + IPv4 + (UDP/TCP) frame. Routing decisions only need:
    // - EtherType
    // - IPv4 header with src/dst/protocol
    // - First 4 bytes of transport header (ports)
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4 EtherType

    let ip_start = 14;
    frame[ip_start] = 0x45; // IPv4, IHL=5
    frame[ip_start + 9] = protocol; // TCP=6, UDP=17
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    let transport_start = ip_start + 20;
    frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());

    frame
}

fn build_ipv4_tcp_frame_with_flags(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 20 + 20];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip_start = 14;
    frame[ip_start] = 0x45;
    frame[ip_start + 9] = 6;
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    let transport_start = ip_start + 20;
    frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    frame[transport_start + 12] = 0x50;
    frame[transport_start + 13] = flags;

    frame
}

fn build_ipv4_tcp_frame_with_payload(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    // PSH+ACK data segment with a correct IPv4 total length, as NDIS
    // delivers it. tcp_payload() trusts that length, so frames built
    // without it carry no readable payload by design.
    let mut frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x18);
    let ip_start = 14;
    let total_len = (20 + 20 + payload.len()) as u16;
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn test_packet_work_data_for_tunnel_copies_complete_frame() {
    let frame = build_ipv4_tcp_frame_with_flags(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(128, 116, 50, 100),
        40000,
        443,
        0x02,
    );

    let packet_data = packet_work_data_for_tunnel(&frame).expect("frame should fit");

    assert_eq!(packet_data.as_slice(), frame.as_slice());
}

#[test]
fn test_packet_work_data_for_tunnel_rejects_oversized_frame() {
    let frame = vec![0u8; MAX_PACKET_SIZE + 1];

    assert!(packet_work_data_for_tunnel(&frame).is_none());
}

#[test]
fn test_forwardable_tunnel_ip_packet_returns_declared_ipv4_len() {
    let mut frame = build_ipv4_tcp_frame_with_flags(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(128, 116, 50, 100),
        40001,
        443,
        0x02,
    );
    let ip_start = 14;
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&40u16.to_be_bytes());
    frame.extend_from_slice(&[0xAA; 12]);

    let ip_packet = forwardable_tunnel_ip_packet(&frame).expect("complete packet should forward");

    assert_eq!(ip_packet.len(), 40);
}

#[test]
fn test_forwardable_tunnel_ip_packet_rejects_incomplete_ipv4_payload() {
    let mut frame = build_ipv4_tcp_frame_with_flags(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(128, 116, 50, 100),
        40002,
        443,
        0x02,
    );
    let ip_start = 14;
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&60u16.to_be_bytes());

    assert!(forwardable_tunnel_ip_packet(&frame).is_none());
}

#[test]
fn test_forwardable_tunnel_ip_packet_rejects_total_len_smaller_than_header() {
    let mut frame = build_ipv4_tcp_frame_with_flags(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(128, 116, 50, 100),
        40021,
        443,
        0x02,
    );
    let ip_start = 14;
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&16u16.to_be_bytes());

    assert!(forwardable_tunnel_ip_packet(&frame).is_none());
}

#[test]
fn test_forwardable_tunnel_ip_packet_rejects_payload_larger_than_buffer() {
    let ip_total_len = MAX_PACKET_SIZE + 1;
    let mut frame = vec![0u8; 14 + ip_total_len];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip_start = 14;
    frame[ip_start] = 0x45;
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    frame[ip_start + 9] = 6;
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&[10, 0, 0, 2]);
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&[128, 116, 50, 100]);

    assert!(forwardable_tunnel_ip_packet(&frame).is_none());
}

fn build_vlan_ipv4_frame(
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    // Ethernet + single 802.1Q VLAN tag + IPv4 + transport header
    let mut frame = vec![0u8; 14 + 4 + 20 + 8];
    frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes()); // VLAN EtherType
    frame[14..16].copy_from_slice(&0x0001u16.to_be_bytes()); // VLAN TCI (VID=1)
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // Encapsulated IPv4 EtherType

    let ip_start = 18;
    frame[ip_start] = 0x45; // IPv4, IHL=5
    frame[ip_start + 9] = protocol; // TCP=6, UDP=17
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    let transport_start = ip_start + 20;
    frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());

    frame
}

fn build_llc_snap_ipv4_frame(
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    // IEEE 802.3 length + LLC/SNAP + IPv4 + transport header
    let payload_len = (8 + 20 + 8) as u16;
    let mut frame = vec![0u8; 14 + payload_len as usize];
    frame[12..14].copy_from_slice(&payload_len.to_be_bytes()); // 802.3 length

    // LLC + SNAP header
    frame[14] = 0xAA; // DSAP
    frame[15] = 0xAA; // SSAP
    frame[16] = 0x03; // Control (UI)
    frame[17..20].copy_from_slice(&[0x00, 0x00, 0x00]); // OUI
    frame[20..22].copy_from_slice(&0x0800u16.to_be_bytes()); // SNAP EtherType: IPv4

    let ip_start = 22;
    frame[ip_start] = 0x45; // IPv4, IHL=5
    frame[ip_start + 9] = protocol; // TCP=6, UDP=17
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    let transport_start = ip_start + 20;
    frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());

    frame
}

#[test]
fn owner_table_growth_is_retried_before_delivering_any_rows() {
    let mut calls = 0;
    let mut rows = Vec::new();
    read_owner_rows(
        |buffer, size| {
            calls += 1;
            match calls {
                1 => {
                    assert!(buffer.is_none());
                    *size = 8;
                    122
                }
                2 => {
                    assert!(buffer.is_some());
                    *size = 12;
                    122
                }
                3 => {
                    let buffer = buffer.unwrap().cast::<u32>();
                    unsafe {
                        buffer.write(2);
                        buffer.add(1).write(17);
                        buffer.add(2).write(42);
                    }
                    *size = 12;
                    0
                }
                _ => panic!("retry budget exceeded"),
            }
        },
        |row: u32| rows.push(row),
    )
    .unwrap();
    assert_eq!(calls, 3);
    assert_eq!(rows, [17, 42]);
}

#[test]
fn owner_table_read_leaves_room_for_sockets_opened_after_the_size_probe() {
    let mut calls = 0;
    let mut rows = Vec::new();
    read_owner_rows(
        |buffer, size| {
            calls += 1;
            let Some(buffer) = buffer else {
                *size = 8; // one row
                return 122;
            };
            // A second socket opened after the probe. It must still fit.
            assert!(*size >= 12, "the read asked for no spare room");
            let buffer = buffer.cast::<u32>();
            unsafe {
                buffer.write(2);
                buffer.add(1).write(17);
                buffer.add(2).write(42);
            }
            *size = 12;
            0
        },
        |row: u32| rows.push(row),
    )
    .unwrap();
    assert_eq!(calls, 2, "a grown table cost an extra round");
    assert_eq!(rows, [17, 42]);
}

#[test]
fn incomplete_owner_tables_never_publish_partial_or_empty_results() {
    for failure in [5u32, 122, 13, 14, 15] {
        let mut calls = 0;
        let mut delivered = 0;
        let result = read_owner_rows(
            |buffer, size| {
                calls += 1;
                if buffer.is_none() {
                    *size = 8;
                    return 122;
                }
                if failure == 5 {
                    return 5;
                }
                if failure == 122 {
                    *size += 4;
                    return 122;
                }
                unsafe {
                    let buffer = buffer.unwrap().cast::<u32>();
                    // Two advertised rows cannot fit into the eight-byte reply.
                    buffer.write(if failure == 13 { 2 } else { 0 });
                    buffer.add(1).write(17);
                }
                *size = if failure == 14 {
                    3
                } else if failure == 15 {
                    // A reply larger than the buffer it was given.
                    *size + 4
                } else {
                    8
                };
                0
            },
            |_row: u32| delivered += 1,
        );
        assert_eq!(
            result,
            Err(if failure == 5 || failure == 122 {
                failure
            } else {
                13
            })
        );
        assert_eq!(
            delivered, 0,
            "a failed refresh must not supply a replacement snapshot"
        );
        assert_eq!(calls, if failure == 122 { 4 } else { 2 });
    }
    let mut calls = 0;
    assert_eq!(
        read_owner_rows(
            |_, size| {
                calls += 1;
                *size = u32::MAX;
                122
            },
            |_: u32| panic!("no allocation or rows permitted")
        ),
        Err(8)
    );
    assert_eq!(calls, 1);
}

#[test]
fn a_real_half_closed_windows_tcp_socket_keeps_its_captured_path() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let src_port = client.local_addr().unwrap().port();
    let dst_port = listener.local_addr().unwrap().port();
    let ip = Ipv4Addr::LOCALHOST;
    let key = InlineCacheKey::Tcp(ip, src_port, ip, dst_port);
    let mut captures = InlineCache::from_iter([(
        key,
        InlineCacheEntry::Tcp {
            initial_sequence: 1,
            captured_at: Instant::now() - Duration::from_secs(1),
        },
    )]);
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let started = Instant::now();
    let owners = read_connection_owners().unwrap();
    assert!(
        owners.contains_key(&ConnectionKey::tcp(ip, src_port, ip, dst_port)),
        "Windows must still report this half-closed socket"
    );
    let mut snapshot = ProcessSnapshot::empty(Default::default());
    snapshot.connections = owners;
    snapshot.owner_table_started_at = Some(started);
    prune_inline_cache_on_snapshot_refresh(&mut captures, &snapshot);
    assert!(
        captures.contains_key(&key),
        "a FIN cannot retire a socket still present in Windows"
    );
}

#[test]
fn native_owner_tables_identify_owned_loopback_sockets() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let owners = read_connection_owners().expect("read-only native owner query");
    let loopback = Ipv4Addr::LOCALHOST;
    assert_eq!(
        owners.get(&ConnectionKey::tcp(
            loopback,
            client.local_addr().unwrap().port(),
            loopback,
            listener.local_addr().unwrap().port()
        )),
        Some(&std::process::id())
    );
    assert_eq!(
        owners.get(&ConnectionKey::new(
            loopback,
            udp.local_addr().unwrap().port(),
            Protocol::Udp
        )),
        Some(&std::process::id())
    );
}

#[test]
fn a_successful_empty_owner_table_is_distinct_from_a_failed_read() {
    let mut calls = 0;
    let mut delivered = 0;
    let result = read_owner_rows(
        |buffer, size| {
            calls += 1;
            *size = 4;
            if let Some(buffer) = buffer {
                unsafe { buffer.cast::<u32>().write(0) };
                0
            } else {
                122
            }
        },
        |_: u32| delivered += 1,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 2);
    assert_eq!(delivered, 0);
}

#[test]
fn test_bounded_ip_helper_entries_accepts_entries_inside_buffer() {
    let entry_size = 24;
    assert_eq!(
        bounded_ip_helper_entries(4 + entry_size * 3, 3, entry_size),
        3
    );
}

#[test]
fn test_bounded_ip_helper_entries_caps_overadvertised_table() {
    let entry_size = 24;
    assert_eq!(
        bounded_ip_helper_entries(4 + entry_size * 2, u32::MAX, entry_size),
        2
    );
}

#[test]
fn test_bounded_ip_helper_entries_rejects_truncated_buffers() {
    assert_eq!(bounded_ip_helper_entries(3, 1, 24), 0);
    assert_eq!(bounded_ip_helper_entries(4, 1, 24), 0);
}

fn build_pppoe_ipv4_frame(
    protocol_field_compressed: bool,
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    // Ethernet + PPPoE session + PPP protocol + IPv4 + transport
    let ppp_protocol_len = if protocol_field_compressed { 1 } else { 2 };
    let mut frame = vec![0u8; 14 + 6 + ppp_protocol_len + 20 + 8];
    frame[12..14].copy_from_slice(&0x8864u16.to_be_bytes()); // PPPoE Session EtherType

    let pppoe_start = 14;
    frame[pppoe_start] = 0x11; // Version=1, Type=1
    frame[pppoe_start + 1] = 0x00; // Code=Session Data
    frame[pppoe_start + 2..pppoe_start + 4].copy_from_slice(&0x0001u16.to_be_bytes()); // Session ID
    let payload_len = (ppp_protocol_len + 20 + 8) as u16;
    frame[pppoe_start + 4..pppoe_start + 6].copy_from_slice(&payload_len.to_be_bytes());

    if protocol_field_compressed {
        frame[pppoe_start + 6] = 0x21; // PPP protocol (PFC-compressed): IPv4
    } else {
        frame[pppoe_start + 6..pppoe_start + 8].copy_from_slice(&0x0021u16.to_be_bytes()); // PPP protocol: IPv4
    }

    let ip_start = pppoe_start + 6 + ppp_protocol_len;
    frame[ip_start] = 0x45; // IPv4, IHL=5
    frame[ip_start + 9] = protocol; // TCP=6, UDP=17
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    let transport_start = ip_start + 20;
    frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());

    frame
}

#[allow(clippy::too_many_arguments)]
fn build_pppoe_ipv4_udp_fragment_frame(
    protocol_field_compressed: bool,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    identification: u16,
    fragment_offset_blocks: u16,
    more_fragments: bool,
    payload_len: usize,
) -> Vec<u8> {
    let ppp_protocol_len = if protocol_field_compressed { 1 } else { 2 };
    let payload_len = if fragment_offset_blocks == 0 {
        payload_len.max(8)
    } else {
        payload_len
    };
    let ip_total_len = 20 + payload_len;

    let mut frame = vec![0u8; 14 + 6 + ppp_protocol_len + ip_total_len];
    frame[12..14].copy_from_slice(&0x8864u16.to_be_bytes()); // PPPoE Session EtherType

    let pppoe_start = 14;
    frame[pppoe_start] = 0x11; // Version=1, Type=1
    frame[pppoe_start + 1] = 0x00; // Code=Session Data
    frame[pppoe_start + 2..pppoe_start + 4].copy_from_slice(&0x0001u16.to_be_bytes()); // Session ID
    let ppp_payload_len = (ppp_protocol_len + ip_total_len) as u16;
    frame[pppoe_start + 4..pppoe_start + 6].copy_from_slice(&ppp_payload_len.to_be_bytes());

    if protocol_field_compressed {
        frame[pppoe_start + 6] = 0x21; // PPP protocol (PFC-compressed): IPv4
    } else {
        frame[pppoe_start + 6..pppoe_start + 8].copy_from_slice(&0x0021u16.to_be_bytes()); // PPP protocol: IPv4
    }

    let ip_start = pppoe_start + 6 + ppp_protocol_len;
    frame[ip_start] = 0x45; // IPv4, IHL=5
    frame[ip_start + 9] = 17; // UDP
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    frame[ip_start + 4..ip_start + 6].copy_from_slice(&identification.to_be_bytes());
    let fragment_bits = (fragment_offset_blocks & 0x1FFF) | if more_fragments { 0x2000 } else { 0 };
    frame[ip_start + 6..ip_start + 8].copy_from_slice(&fragment_bits.to_be_bytes());
    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    if fragment_offset_blocks == 0 {
        let transport_start = ip_start + 20;
        frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
        frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    }

    frame
}

fn build_raw_ipv4_packet(
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + 8];
    let packet_len = packet.len() as u16;
    packet[0] = 0x45; // IPv4, IHL=5
    packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
    packet[9] = protocol; // TCP=6, UDP=17
    packet[12..16].copy_from_slice(&src_ip.octets());
    packet[16..20].copy_from_slice(&dst_ip.octets());

    let transport_start = 20;
    packet[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
    packet[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());

    packet
}

fn build_ppp_ipv4_packet(
    with_address_control: bool,
    protocol_field_compressed: bool,
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let raw_ip = build_raw_ipv4_packet(protocol, src_ip, dst_ip, src_port, dst_port);
    let mut packet = Vec::with_capacity(
        (if with_address_control { 2 } else { 0 })
            + (if protocol_field_compressed { 1 } else { 2 })
            + raw_ip.len(),
    );

    if with_address_control {
        packet.extend_from_slice(&[0xFF, 0x03]);
    }

    if protocol_field_compressed {
        packet.push(0x21);
    } else {
        packet.extend_from_slice(&[0x00, 0x21]);
    }

    packet.extend_from_slice(&raw_ip);
    packet
}

fn build_ipv4_udp_fragment_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    identification: u16,
    fragment_offset_blocks: u16,
    more_fragments: bool,
) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4 EtherType

    let ip_start = 14;
    frame[ip_start] = 0x45; // IPv4, IHL=5
    frame[ip_start + 9] = 17; // UDP
    frame[ip_start + 2..ip_start + 4].copy_from_slice(&(28u16).to_be_bytes()); // IPv4 total len
    frame[ip_start + 4..ip_start + 6].copy_from_slice(&identification.to_be_bytes());

    let fragment_bits = (fragment_offset_blocks & 0x1FFF) | if more_fragments { 0x2000 } else { 0 };
    frame[ip_start + 6..ip_start + 8].copy_from_slice(&fragment_bits.to_be_bytes());

    frame[ip_start + 12..ip_start + 16].copy_from_slice(&src_ip.octets());
    frame[ip_start + 16..ip_start + 20].copy_from_slice(&dst_ip.octets());

    if fragment_offset_blocks == 0 {
        let transport_start = ip_start + 20;
        frame[transport_start..transport_start + 2].copy_from_slice(&src_port.to_be_bytes());
        frame[transport_start + 2..transport_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    }

    frame
}

#[test]
fn test_select_default_route_interface_index_accepts_zero_gateway_ppp_route() {
    let selected = ParallelInterceptor::select_default_route_interface_index([
        (0, 0, 0, 25, 10),         // PPP-like default route
        (0, 0xFFFFFF00, 0, 30, 5), // non-default route
    ]);

    assert_eq!(selected, Some((25, 10, 0)));
}

#[test]
fn test_select_default_route_interface_index_prefers_lowest_metric() {
    let selected = ParallelInterceptor::select_default_route_interface_index([
        (0, 0, 0, 8, 50),          // default route, higher metric
        (0, 0, 0x01010101, 9, 20), // default route, lower metric
        (0, 0xFFFF0000, 0, 7, 1),  // non-default route
    ]);

    assert_eq!(selected, Some((9, 20, 0x01010101)));
}

#[test]
fn test_parse_interface_index_output_extracts_first_integer_line() {
    let stdout = "\n\n  42 \n";
    assert_eq!(
        ParallelInterceptor::parse_interface_index_output(stdout),
        Some(42)
    );
}

#[test]
fn test_parse_interface_index_output_ignores_non_numeric_output() {
    let stdout = "InterfaceIndex\n----\n";
    assert_eq!(
        ParallelInterceptor::parse_interface_index_output(stdout),
        None
    );
}

#[test]
fn test_is_point_to_point_interface_type_or_name_detects_ppp_if_type() {
    use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_PPP;

    assert!(
        ParallelInterceptor::is_point_to_point_interface_type_or_name(
            IF_TYPE_PPP,
            "Ethernet",
            "Intel Ethernet",
        )
    );
}

#[test]
fn test_is_point_to_point_interface_type_or_name_detects_pppoe_name() {
    use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_ETHERNET_CSMACD;

    assert!(
        ParallelInterceptor::is_point_to_point_interface_type_or_name(
            IF_TYPE_ETHERNET_CSMACD,
            "WAN Miniport (PPPOE)",
            "",
        )
    );
}

#[test]
fn test_is_point_to_point_interface_type_or_name_detects_wan_hint_in_description() {
    use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_ETHERNET_CSMACD;

    assert!(
        ParallelInterceptor::is_point_to_point_interface_type_or_name(
            IF_TYPE_ETHERNET_CSMACD,
            "Ethernet 3",
            "NDISWANIP",
        )
    );
}

#[test]
fn test_infer_point_to_point_default_route_requires_wan_ppp_hint_for_zero_next_hop() {
    assert!(!infer_point_to_point_default_route(true, false, false));
    assert!(infer_point_to_point_default_route(true, false, true));
}

#[test]
fn test_infer_point_to_point_default_route_keeps_interface_signal_primary() {
    assert!(infer_point_to_point_default_route(false, true, false));
}

#[test]
fn test_is_point_to_point_interface_type_or_name_rejects_wifi_name() {
    use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_IEEE80211;

    assert!(
        !ParallelInterceptor::is_point_to_point_interface_type_or_name(
            IF_TYPE_IEEE80211,
            "Wi-Fi",
            "Intel Wireless AX210",
        )
    );
}

/// The support ticket: NordVPN's adapter is called "NordLynx", which contains
/// neither "nordvpn" nor "vpn" nor "tunnel", so every substring check we had
/// missed it and the picker offered it as the physical adapter.
#[test]
fn test_third_party_vpn_product_matches_nordlynx() {
    assert_eq!(
        ParallelInterceptor::third_party_vpn_product("NordLynx"),
        Some("NordVPN")
    );
    assert_eq!(
        ParallelInterceptor::third_party_vpn_product("NordLynx Tunnel"),
        Some("NordVPN")
    );
}

#[test]
fn test_third_party_vpn_product_ignores_real_nics() {
    for name in [
        "Ethernet",
        "Wi-Fi",
        "Realtek PCIe GbE Family Controller",
        "Intel(R) Wi-Fi 6 AX201 160MHz",
        "WAN Network Interface (IP)",
    ] {
        assert_eq!(
            ParallelInterceptor::third_party_vpn_product(name),
            None,
            "'{name}' must not be classified as a third-party VPN"
        );
    }
}

/// Our own adapter is Wintun-backed and its description reads
/// "Wintun Userspace Tunnel". The product list holds brand strings only, so it
/// can never swallow SwiftTunnel's own interface.
#[test]
fn test_third_party_vpn_product_ignores_our_own_adapter() {
    assert_eq!(
        ParallelInterceptor::third_party_vpn_product("SwiftTunnel"),
        None
    );
    assert_eq!(
        ParallelInterceptor::third_party_vpn_product("Wintun Userspace Tunnel"),
        None
    );
}

#[test]
fn test_score_physical_candidate_skips_unknown_non_default_route() {
    let score = ParallelInterceptor::score_physical_candidate("", 3, false);
    assert_eq!(score, None);
}

#[test]
fn test_score_physical_candidate_keeps_unknown_default_route_adapter() {
    let score = ParallelInterceptor::score_physical_candidate("", 3, true);
    assert_eq!(score, Some(1007));
}

#[test]
fn test_score_physical_candidate_deprioritizes_wan_when_not_default_route() {
    let wan_score =
        ParallelInterceptor::score_physical_candidate("WAN Network Interface (BH)", 0, false)
            .expect("WAN candidate should still be scored");
    let wifi_score = ParallelInterceptor::score_physical_candidate("Wi-Fi", 4, false)
        .expect("Wi-Fi candidate should be scored");

    assert!(
        wifi_score > wan_score,
        "Wi-Fi score ({wifi_score}) should outrank WAN score ({wan_score})"
    );
}

#[test]
fn test_score_physical_candidate_prefers_wan_ip_variant() {
    let bh = ParallelInterceptor::score_physical_candidate("WAN Network Interface (BH)", 0, false)
        .expect("BH should score");
    let ipv6 =
        ParallelInterceptor::score_physical_candidate("WAN Network Interface (IPv6)", 1, false)
            .expect("IPv6 should score");
    let ip = ParallelInterceptor::score_physical_candidate("WAN Network Interface (IP)", 2, false)
        .expect("IP should score");

    assert!(
        ip > bh,
        "IPv4 WAN score ({ip}) should outrank BH score ({bh})"
    );
    assert!(
        ip > ipv6,
        "IPv4 WAN score ({ip}) should outrank IPv6 score ({ipv6})"
    );
}

#[test]
fn test_should_allow_virtual_default_route_candidate_in_smart_auto() {
    assert!(
        ParallelInterceptor::should_allow_virtual_default_route_candidate(
            true,
            Some(42),
            Some(42),
            false,
        )
    );
}

#[test]
fn test_should_reject_virtual_candidate_when_not_default_route() {
    assert!(
        !ParallelInterceptor::should_allow_virtual_default_route_candidate(
            true,
            Some(42),
            Some(43),
            false,
        )
    );
}

#[test]
fn test_should_reject_virtual_candidate_in_manual_mode() {
    assert!(
        !ParallelInterceptor::should_allow_virtual_default_route_candidate(
            true,
            Some(42),
            Some(42),
            true,
        )
    );
}

#[test]
fn test_virtual_default_route_candidate_outranks_non_default_physical_candidate() {
    let virtual_score = ParallelInterceptor::score_physical_candidate("NordVPN Tunnel", 1, true)
        .expect("virtual adapter should score when treated as default-route");
    let ethernet_score = ParallelInterceptor::score_physical_candidate("Ethernet", 0, false)
        .expect("ethernet adapter should score");

    assert!(virtual_score > ethernet_score);

    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "eth-guid".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth".to_string(),
            if_index: Some(11),
            score: ethernet_score,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "vpn-guid".to_string(),
            friendly_name: "NordVPN Tunnel".to_string(),
            description: "NordVPN Tunnel".to_string(),
            kind: "tunnel".to_string(),
            internal_name: "nordvpn".to_string(),
            if_index: Some(77),
            score: virtual_score,
            is_up: Some(true),
        },
    ];

    let selected =
        ParallelInterceptor::select_best_physical_candidate(&candidates, Some(77), false)
            .expect("expected a best candidate");
    assert_eq!(selected.friendly_name, "NordVPN Tunnel");
}

#[test]
fn driver_adapter_list_answers_the_binding_question_by_guid() {
    let names = [
        r"\DEVICE\{F3676A4E-A75E-4F44-878A-0A5DE51078BC}",
        r"\DEVICE\{4C54BC71-312B-48F7-A0DF-D3EEEAAB3D7B}",
    ];
    let listed =
        |guid: &str| ParallelInterceptor::adapter_names_include_guid(names.iter().copied(), guid);
    // The driver reports upper case; the route lookup yields lower case.
    assert!(listed("4c54bc71-312b-48f7-a0df-d3eeeaab3d7b"));
    // An adapter the filter is not attached to is simply absent, and an
    // unknown GUID must never be read as "bound".
    assert!(!listed("00000000-0000-0000-0000-000000000000"));
    assert!(!listed(""));
    assert!(!ParallelInterceptor::adapter_names_include_guid(
        std::iter::empty(),
        "4c54bc71-312b-48f7-a0df-d3eeeaab3d7b"
    ));
}

#[test]
fn test_select_best_physical_candidate_strict_default_prefers_matching_if_index() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "eth-guid".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth".to_string(),
            if_index: Some(20),
            score: 9000,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "wifi-guid".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Wi-Fi".to_string(),
            kind: "wifi".to_string(),
            internal_name: "wifi".to_string(),
            if_index: Some(11),
            score: 1,
            is_up: Some(true),
        },
    ];

    let selected = ParallelInterceptor::select_best_physical_candidate(&candidates, Some(11), true)
        .expect("should select a candidate");

    assert_eq!(selected.if_index, Some(11));
    assert_eq!(selected.friendly_name, "Wi-Fi");
}

#[test]
fn test_select_best_physical_candidate_strict_default_returns_none_when_no_match() {
    let candidates = vec![PhysicalCandidate {
        idx: 0,
        guid: "eth-guid".to_string(),
        friendly_name: "Ethernet".to_string(),
        description: "Ethernet".to_string(),
        kind: "ethernet".to_string(),
        internal_name: "eth".to_string(),
        if_index: Some(20),
        score: 9000,
        is_up: Some(true),
    }];

    let selected = ParallelInterceptor::select_best_physical_candidate(&candidates, Some(11), true);
    assert!(selected.is_none());
}

#[test]
fn test_select_best_physical_candidate_strict_wan_only_fallback_selects_ipv4_path() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "wan-bh".to_string(),
            friendly_name: "WAN Network Interface (BH)".to_string(),
            description: "WAN Network Interface (BH)".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-bh".to_string(),
            if_index: Some(17),
            score: ParallelInterceptor::score_physical_candidate(
                "WAN Network Interface (BH)",
                0,
                false,
            )
            .expect("BH should score"),
            is_up: None,
        },
        PhysicalCandidate {
            idx: 1,
            guid: "wan-ipv6".to_string(),
            friendly_name: "WAN Network Interface (IPv6)".to_string(),
            description: "WAN Network Interface (IPv6)".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-ipv6".to_string(),
            if_index: Some(18),
            score: ParallelInterceptor::score_physical_candidate(
                "WAN Network Interface (IPv6)",
                1,
                false,
            )
            .expect("IPv6 should score"),
            is_up: None,
        },
        PhysicalCandidate {
            idx: 2,
            guid: "wan-ip".to_string(),
            friendly_name: "WAN Network Interface (IP)".to_string(),
            description: "WAN Network Interface (IP)".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-ip".to_string(),
            if_index: Some(10),
            score: ParallelInterceptor::score_physical_candidate(
                "WAN Network Interface (IP)",
                2,
                false,
            )
            .expect("IP should score"),
            is_up: None,
        },
    ];

    let (selected, fallback_used) =
        ParallelInterceptor::select_best_physical_candidate_with_wan_fallback(
            &candidates,
            Some(11),
            true,
        );

    assert!(fallback_used, "WAN-only fallback should have been used");
    assert_eq!(
        selected.map(|c| c.friendly_name.as_str()),
        Some("WAN Network Interface (IP)")
    );
}

#[test]
fn test_select_best_physical_candidate_strict_non_wan_no_fallback() {
    let candidates = vec![PhysicalCandidate {
        idx: 0,
        guid: "eth-guid".to_string(),
        friendly_name: "Ethernet".to_string(),
        description: "Ethernet".to_string(),
        kind: "ethernet".to_string(),
        internal_name: "eth".to_string(),
        if_index: Some(20),
        score: 9000,
        is_up: Some(true),
    }];

    let (selected, fallback_used) =
        ParallelInterceptor::select_best_physical_candidate_with_wan_fallback(
            &candidates,
            Some(11),
            true,
        );

    assert!(
        !fallback_used,
        "fallback must not run for non-WAN candidates"
    );
    assert!(selected.is_none());
}

#[test]
fn test_point_to_point_wan_candidate_prefers_ipv4_wan_over_ethernet() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "eth-guid".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Realtek PCIe GbE Family Controller".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth".to_string(),
            if_index: Some(20),
            score: ParallelInterceptor::score_physical_candidate("Ethernet", 0, false)
                .expect("Ethernet should score"),
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "wan-bh".to_string(),
            friendly_name: "WAN Network Interface (BH)".to_string(),
            description: "NDISWAN adapter".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-bh".to_string(),
            if_index: Some(17),
            score: ParallelInterceptor::score_physical_candidate(
                "WAN Network Interface (BH)",
                1,
                false,
            )
            .expect("BH should score"),
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 2,
            guid: "wan-ip".to_string(),
            friendly_name: "WAN Network Interface (IP)".to_string(),
            description: "NDISWAN adapter".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-ip".to_string(),
            if_index: Some(10),
            score: ParallelInterceptor::score_physical_candidate(
                "WAN Network Interface (IP)",
                2,
                false,
            )
            .expect("IP should score"),
            is_up: Some(true),
        },
    ];

    let selected = ParallelInterceptor::select_point_to_point_wan_candidate(&candidates)
        .expect("PPPoE fallback should select a WAN candidate");

    assert_eq!(selected.friendly_name, "WAN Network Interface (IP)");
}

#[test]
fn test_point_to_point_wan_candidate_ignores_down_adapter_when_up_exists() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "wan-ip-down".to_string(),
            friendly_name: "WAN Network Interface (IP)".to_string(),
            description: "NDISWAN adapter".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-ip-down".to_string(),
            if_index: Some(10),
            score: 5000,
            is_up: Some(false),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "wan-ip-up".to_string(),
            friendly_name: "WAN Network Interface (IP)".to_string(),
            description: "NDISWAN adapter #2".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan-ip-up".to_string(),
            if_index: Some(11),
            score: 1,
            is_up: Some(true),
        },
    ];

    let selected = ParallelInterceptor::select_point_to_point_wan_candidate(&candidates)
        .expect("PPPoE fallback should select the UP WAN candidate");

    assert_eq!(selected.guid, "wan-ip-up");
}

#[test]
fn test_should_rebind_on_route_change_rebinds_exact_match_mismatch() {
    assert!(ParallelInterceptor::should_rebind_on_route_change(
        false,
        true,
        false,
        false,
        true,
        BindingStage::ExactRouteMatch.as_str(),
    ));
}

#[test]
fn test_should_rebind_on_route_change_ignores_wan_fallback_mismatch() {
    assert!(!ParallelInterceptor::should_rebind_on_route_change(
        false,
        true,
        false,
        false,
        true,
        BindingStage::WanFallback.as_str(),
    ));
}

#[test]
fn test_should_rebind_on_route_change_still_rebinds_when_route_changes() {
    assert!(ParallelInterceptor::should_rebind_on_route_change(
        false,
        true,
        false,
        true,
        true,
        BindingStage::WanFallback.as_str(),
    ));
}

#[test]
fn test_should_rebind_on_route_change_ignores_unresolved_probe_even_if_adapter_down() {
    assert!(!ParallelInterceptor::should_rebind_on_route_change(
        false,
        false,
        true,
        false,
        false,
        BindingStage::ExactRouteMatch.as_str(),
    ));
}

#[test]
fn test_should_rebind_on_route_change_rebinds_confirmed_adapter_down() {
    assert!(ParallelInterceptor::should_rebind_on_route_change(
        false,
        true,
        true,
        false,
        false,
        BindingStage::ExactRouteMatch.as_str(),
    ));
}

#[test]
fn test_should_rebind_on_route_change_unresolved_probe_cannot_loop_rebinds() {
    for _ in 0..10 {
        assert!(!ParallelInterceptor::should_rebind_on_route_change(
            false,
            false,
            true,
            false,
            true,
            BindingStage::ExactRouteMatch.as_str(),
        ));
    }
}

#[test]
fn test_select_route_owner_named_candidate_uses_unique_owner_name_match() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "wifi-guid".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_string(),
            kind: "wifi".to_string(),
            internal_name: "wifi".to_string(),
            if_index: None,
            score: 120,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "eth-guid".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Realtek PCIe GbE Family Controller".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "ethernet".to_string(),
            if_index: Some(12),
            score: 110,
            is_up: Some(false),
        },
    ];
    let route_owner = Some((
        "Wi-Fi".to_string(),
        "Intel(R) Wi-Fi 6 AX201 160MHz".to_string(),
        "wifi".to_string(),
        false,
    ));

    let selected =
        ParallelInterceptor::select_route_owner_named_candidate(&candidates, route_owner.as_ref());

    assert_eq!(
        selected.map(|candidate| candidate.guid.as_str()),
        Some("wifi-guid")
    );
}

#[test]
fn test_select_route_owner_named_candidate_rejects_ambiguous_matches() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "eth-a".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "USB Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth-a".to_string(),
            if_index: Some(21),
            score: 100,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "eth-b".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Dock Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth-b".to_string(),
            if_index: Some(22),
            score: 100,
            is_up: Some(true),
        },
    ];
    let route_owner = Some((
        "Ethernet".to_string(),
        "Ethernet".to_string(),
        "ethernet".to_string(),
        false,
    ));

    let selected =
        ParallelInterceptor::select_route_owner_named_candidate(&candidates, route_owner.as_ref());

    assert!(
        selected.is_none(),
        "ambiguous owner-name matches must not auto-select"
    );
}

#[test]
fn test_route_owner_fallback_allows_missing_binding_precheck() {
    let missing = VpnError::SplitTunnel(
        "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter 'Ethernet'".to_string(),
    );

    assert!(
        ParallelInterceptor::should_try_route_owner_fallback_after_binding_check(Some(&missing))
    );
}

#[test]
fn test_route_owner_fallback_allows_disabled_binding_precheck() {
    let disabled = VpnError::SplitTunnel(
        "winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter 'Wi-Fi'".to_string(),
    );

    assert!(
        ParallelInterceptor::should_try_route_owner_fallback_after_binding_check(Some(&disabled))
    );
}

#[test]
fn test_route_owner_fallback_rejects_unrelated_binding_error() {
    let unrelated = VpnError::SplitTunnel("Failed to enumerate adapters".to_string());

    assert!(
        !ParallelInterceptor::should_try_route_owner_fallback_after_binding_check(Some(&unrelated))
    );
}

#[test]
fn test_route_owner_fallback_allows_clean_precheck() {
    assert!(ParallelInterceptor::should_try_route_owner_fallback_after_binding_check(None));
}

#[test]
fn test_select_single_viable_candidate_selects_only_safe_candidate() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "wifi-guid".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Intel Wi-Fi".to_string(),
            kind: "wifi".to_string(),
            internal_name: "wifi".to_string(),
            if_index: None,
            score: 90,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "wan-guid".to_string(),
            friendly_name: "WAN Network Interface (IP)".to_string(),
            description: "WAN Network Interface (IP)".to_string(),
            kind: "ppp".to_string(),
            internal_name: "wan".to_string(),
            if_index: Some(20),
            score: -100,
            is_up: Some(true),
        },
    ];

    let selected = ParallelInterceptor::select_single_viable_candidate(&candidates);

    assert_eq!(
        selected.map(|candidate| candidate.guid.as_str()),
        Some("wifi-guid")
    );
}

#[test]
fn test_select_single_viable_candidate_rejects_multiple_safe_candidates() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "wifi-guid".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Intel Wi-Fi".to_string(),
            kind: "wifi".to_string(),
            internal_name: "wifi".to_string(),
            if_index: None,
            score: 90,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "eth-guid".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Realtek Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth".to_string(),
            if_index: None,
            score: 100,
            is_up: Some(true),
        },
    ];

    assert!(ParallelInterceptor::select_single_viable_candidate(&candidates).is_none());
}

#[test]
fn test_select_single_viable_candidate_rejects_nameless_ppp_wan_candidate() {
    let candidates = vec![PhysicalCandidate {
        idx: 0,
        guid: "wan-guid".to_string(),
        friendly_name: "".to_string(),
        description: "WAN Network Interface (IP)".to_string(),
        kind: "ppp".to_string(),
        internal_name: "wan".to_string(),
        if_index: Some(25),
        score: -100,
        is_up: Some(true),
    }];

    assert!(ParallelInterceptor::select_single_viable_candidate(&candidates).is_none());
}

#[test]
fn test_select_best_physical_candidate_with_preference_selects_matching_guid() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "11111111-1111-1111-1111-111111111111".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "\\\\DEVICE\\\\{11111111-1111-1111-1111-111111111111}".to_string(),
            if_index: Some(20),
            score: 9000,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Wi-Fi".to_string(),
            kind: "wifi".to_string(),
            internal_name: "\\\\DEVICE\\\\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
            if_index: Some(12),
            score: 1,
            is_up: Some(true),
        },
    ];

    let (selected, fallback_used, preferred_used) =
        ParallelInterceptor::select_best_physical_candidate_with_preference(
            &candidates,
            Some(11),
            true,
            Some(&AdapterBindingPreference {
                guid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
                source: BindingPreferenceSource::Manual,
                network_signature: None,
            }),
        );

    assert!(preferred_used);
    assert!(!fallback_used);
    assert_eq!(selected.map(|c| c.friendly_name.as_str()), Some("Wi-Fi"));
}

#[test]
fn test_select_best_physical_candidate_with_preference_falls_back_to_auto_when_missing() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "11111111-1111-1111-1111-111111111111".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "\\\\DEVICE\\\\{11111111-1111-1111-1111-111111111111}".to_string(),
            if_index: Some(20),
            score: 9000,
            is_up: Some(true),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Wi-Fi".to_string(),
            kind: "wifi".to_string(),
            internal_name: "\\\\DEVICE\\\\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
            if_index: Some(12),
            score: 1,
            is_up: Some(true),
        },
    ];

    let (selected, fallback_used, preferred_used) =
        ParallelInterceptor::select_best_physical_candidate_with_preference(
            &candidates,
            None,
            false,
            Some(&AdapterBindingPreference {
                guid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                source: BindingPreferenceSource::Manual,
                network_signature: None,
            }),
        );

    assert!(!preferred_used);
    assert!(!fallback_used);
    assert_eq!(selected.map(|c| c.friendly_name.as_str()), Some("Ethernet"));
}

#[test]
fn test_select_best_physical_candidate_filters_down_adapters_when_up_exists() {
    let candidates = vec![
        PhysicalCandidate {
            idx: 0,
            guid: "eth-guid".to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Ethernet".to_string(),
            kind: "ethernet".to_string(),
            internal_name: "eth".to_string(),
            if_index: Some(20),
            score: 9000,
            is_up: Some(false),
        },
        PhysicalCandidate {
            idx: 1,
            guid: "wifi-guid".to_string(),
            friendly_name: "Wi-Fi".to_string(),
            description: "Wi-Fi".to_string(),
            kind: "wifi".to_string(),
            internal_name: "wifi".to_string(),
            if_index: Some(11),
            score: 1,
            is_up: Some(true),
        },
    ];

    let selected = ParallelInterceptor::select_best_physical_candidate(&candidates, None, false)
        .expect("should select a candidate");

    assert_eq!(selected.friendly_name, "Wi-Fi");
}

#[test]
fn known_down_adapters_cannot_be_selected_by_any_binding_fallback() {
    let mut candidate = PhysicalCandidate {
        idx: 0,
        guid: "eth-guid".into(),
        friendly_name: "Ethernet".into(),
        description: "Ethernet".into(),
        kind: "ethernet".into(),
        internal_name: "\\DEVICE\\{01234567-89ab-cdef-0123-456789abcdef}".into(),
        if_index: Some(20),
        score: 9000,
        is_up: Some(false),
    };
    let owner = Some((
        "Ethernet".into(),
        "Ethernet".into(),
        "ethernet".into(),
        false,
    ));
    assert!(
        ParallelInterceptor::select_best_physical_candidate(
            std::slice::from_ref(&candidate),
            None,
            false
        )
        .is_none()
    );
    assert!(
        ParallelInterceptor::select_best_physical_candidate(
            std::slice::from_ref(&candidate),
            Some(20),
            true
        )
        .is_none()
    );
    assert!(
        ParallelInterceptor::select_route_owner_named_candidate(
            std::slice::from_ref(&candidate),
            owner.as_ref()
        )
        .is_none()
    );
    let preference = AdapterBindingPreference {
        guid: "01234567-89ab-cdef-0123-456789abcdef".into(),
        source: BindingPreferenceSource::RememberedAuto,
        network_signature: None,
    };
    assert!(
        ParallelInterceptor::select_best_physical_candidate_with_preference(
            std::slice::from_ref(&candidate),
            Some(20),
            true,
            Some(&preference)
        )
        .0
        .is_none()
    );
    candidate.friendly_name = "WAN Miniport (IP)".into();
    candidate.description = "WAN Miniport (IP)".into();
    candidate.kind = "ppp".into();
    assert!(
        ParallelInterceptor::select_point_to_point_wan_candidate(std::slice::from_ref(&candidate))
            .is_none()
    );
    assert!(
        ParallelInterceptor::select_best_physical_candidate_with_wan_fallback(
            std::slice::from_ref(&candidate),
            Some(99),
            true
        )
        .0
        .is_none()
    );
    candidate.is_up = None;
    assert!(
        ParallelInterceptor::select_best_physical_candidate(
            std::slice::from_ref(&candidate),
            Some(20),
            true
        )
        .is_some(),
        "unknown status must remain usable for devices Windows cannot query"
    );
    assert!(
        ParallelInterceptor::select_best_physical_candidate_with_preference(
            std::slice::from_ref(&candidate),
            Some(20),
            true,
            Some(&preference)
        )
        .0
        .is_some()
    );
}

#[test]
fn test_parse_ports() {
    // Create minimal Ethernet + IP + TCP frame
    let mut frame = vec![0u8; 54];
    // Ethernet header
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    // IP header
    frame[14] = 0x45; // IPv4, IHL=5
    frame[23] = 6; // TCP
    // TCP header
    frame[34..36].copy_from_slice(&1234u16.to_be_bytes()); // src port
    frame[36..38].copy_from_slice(&80u16.to_be_bytes()); // dst port

    let (src, dst) = parse_ports(&frame).unwrap();
    assert_eq!(src, 1234);
    assert_eq!(dst, 80);
}

#[test]
fn packet_parsers_and_checksum_helpers_tolerate_seeded_header_mutations() {
    use rand::{Rng, RngCore, SeedableRng};
    let mut random = rand::rngs::StdRng::seed_from_u64(0x5357494654504143);
    let udp = build_ipv4_frame(
        17,
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(128, 116, 47, 33),
        50001,
        55000,
    );
    let tcp = build_ipv4_tcp_frame_with_flags(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(128, 116, 47, 33),
        50001,
        443,
        0x02,
    );
    for case in 0..8192 {
        let mut frame = match case % 3 {
            0 => {
                let mut bytes = vec![0; random.gen_range(0..=1600)];
                random.fill_bytes(&mut bytes);
                bytes
            }
            1 => udp.clone(),
            _ => tcp.clone(),
        };
        for _ in 0..4 {
            if !frame.is_empty() {
                let index = random.gen_range(0..frame.len());
                frame[index] = random.r#gen();
            }
        }
        if case % 5 == 0 {
            frame.truncate(random.gen_range(0..=frame.len()));
        }
        let _ = parse_ipv4_header_offset(&frame);
        let _ = parse_ipv4_dst_ip(&frame);
        let _ = parse_ports(&frame);
        let _ = parse_non_initial_fragment_hash(&frame);
        for workers in [0, 1, 4, 16] {
            if let Some(worker) = select_worker_id_for_outbound_packet(&frame, workers) {
                assert!(worker < workers, "case {case}");
            }
        }
        let mut packet = parse_ipv4_header_offset(&frame)
            .map(|offset| frame[offset..].to_vec())
            .unwrap_or(frame);
        let _ = clamp_tcp_mss_for_relay(&mut packet, 576);
        let _ = fix_packet_checksums(&mut packet);
    }
}

#[test]
fn test_parse_ports_vlan_tagged_frame() {
    let frame = build_vlan_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 10),
        Ipv4Addr::new(128, 116, 50, 100),
        54321,
        55000,
    );

    let (src, dst) = parse_ports(&frame).unwrap();
    assert_eq!(src, 54321);
    assert_eq!(dst, 55000);
}

#[test]
fn test_parse_ports_pppoe_ipv4_frame() {
    let frame = build_pppoe_ipv4_frame(
        false,
        17,
        Ipv4Addr::new(192, 168, 1, 20),
        Ipv4Addr::new(128, 116, 80, 12),
        55001,
        62000,
    );

    let (src, dst) = parse_ports(&frame).unwrap();
    assert_eq!(src, 55001);
    assert_eq!(dst, 62000);
}

#[test]
fn test_parse_ports_pppoe_ipv4_frame_with_protocol_field_compression() {
    let frame = build_pppoe_ipv4_frame(
        true,
        17,
        Ipv4Addr::new(192, 168, 1, 21),
        Ipv4Addr::new(128, 116, 80, 13),
        55002,
        62001,
    );

    let (src, dst) = parse_ports(&frame).unwrap();
    assert_eq!(src, 55002);
    assert_eq!(dst, 62001);
}

#[test]
fn test_parse_ports_llc_snap_ipv4_frame() {
    let frame = build_llc_snap_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 30),
        Ipv4Addr::new(128, 116, 80, 30),
        55030,
        62030,
    );

    let (src, dst) = parse_ports(&frame).unwrap();
    assert_eq!(src, 55030);
    assert_eq!(dst, 62030);
}

#[test]
fn test_parse_ports_raw_ipv4_packet() {
    let packet = build_raw_ipv4_packet(
        17,
        Ipv4Addr::new(10, 0, 0, 5),
        Ipv4Addr::new(128, 116, 10, 10),
        53000,
        54000,
    );

    let (src, dst) = parse_ports(&packet).unwrap();
    assert_eq!(src, 53000);
    assert_eq!(dst, 54000);
}

#[test]
fn test_parse_ports_ppp_ipv4_packet_without_ethernet_header() {
    let packet = build_ppp_ipv4_packet(
        false,
        false,
        17,
        Ipv4Addr::new(10, 0, 0, 10),
        Ipv4Addr::new(128, 116, 20, 20),
        53100,
        54100,
    );

    let (src, dst) = parse_ports(&packet).unwrap();
    assert_eq!(src, 53100);
    assert_eq!(dst, 54100);
}

#[test]
fn test_parse_ports_ppp_ipv4_packet_without_ethernet_header_protocol_field_compressed() {
    let packet = build_ppp_ipv4_packet(
        false,
        true,
        17,
        Ipv4Addr::new(10, 0, 0, 12),
        Ipv4Addr::new(128, 116, 22, 22),
        53300,
        54300,
    );

    let (src, dst) = parse_ports(&packet).unwrap();
    assert_eq!(src, 53300);
    assert_eq!(dst, 54300);
}

#[test]
fn test_parse_ports_ppp_ipv4_packet_with_address_control() {
    let packet = build_ppp_ipv4_packet(
        true,
        false,
        17,
        Ipv4Addr::new(10, 0, 0, 11),
        Ipv4Addr::new(128, 116, 21, 21),
        53200,
        54200,
    );

    let (src, dst) = parse_ports(&packet).unwrap();
    assert_eq!(src, 53200);
    assert_eq!(dst, 54200);
}

#[test]
fn test_parse_ports_ppp_ipv4_packet_with_address_control_and_protocol_field_compressed() {
    let packet = build_ppp_ipv4_packet(
        true,
        true,
        17,
        Ipv4Addr::new(10, 0, 0, 13),
        Ipv4Addr::new(128, 116, 23, 23),
        53400,
        54400,
    );

    let (src, dst) = parse_ports(&packet).unwrap();
    assert_eq!(src, 53400);
    assert_eq!(dst, 54400);
}

fn snapshot_with_tunnel_ports(udp_ports: &[u16], tcp_ports: &[u16]) -> ProcessSnapshot {
    ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: udp_ports.iter().copied().collect(),
        tunnel_tcp_ports: tcp_ports.iter().copied().collect(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    }
}

#[test]
fn test_accounting_outbound_matches_tunnel_tcp_source_port() {
    let snapshot = snapshot_with_tunnel_ports(&[], &[50123]);
    let frame = build_ipv4_frame(
        6,
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(128, 116, 50, 100),
        50123,
        443,
    );

    assert!(packet_is_tunnel_process_flow(
        &frame,
        &snapshot,
        FlowAccountingDirection::Outbound,
    ));
}

#[test]
fn test_accounting_outbound_ignores_unrelated_source_port() {
    let snapshot = snapshot_with_tunnel_ports(&[], &[50123]);
    let frame = build_ipv4_frame(
        6,
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(128, 116, 50, 100),
        40000,
        443,
    );

    assert!(!packet_is_tunnel_process_flow(
        &frame,
        &snapshot,
        FlowAccountingDirection::Outbound,
    ));
}

#[test]
fn test_accounting_inbound_matches_tunnel_tcp_destination_port() {
    let snapshot = snapshot_with_tunnel_ports(&[], &[50123]);
    // Inbound: remote server is the source, local tunnel port is the destination.
    let frame = build_ipv4_frame(
        6,
        Ipv4Addr::new(128, 116, 50, 100),
        Ipv4Addr::new(192, 168, 1, 100),
        443,
        50123,
    );

    assert!(packet_is_tunnel_process_flow(
        &frame,
        &snapshot,
        FlowAccountingDirection::Inbound,
    ));
    assert!(
        !packet_is_tunnel_process_flow(&frame, &snapshot, FlowAccountingDirection::Outbound),
        "Inbound frame's source port (443) is not tunnel-owned"
    );
}

#[test]
fn test_accounting_matches_udp_ports_against_udp_set_only() {
    let snapshot = snapshot_with_tunnel_ports(&[51000], &[]);
    let udp_frame = build_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(128, 116, 50, 100),
        51000,
        64000,
    );
    let tcp_frame = build_ipv4_frame(
        6,
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(128, 116, 50, 100),
        51000,
        443,
    );

    assert!(packet_is_tunnel_process_flow(
        &udp_frame,
        &snapshot,
        FlowAccountingDirection::Outbound,
    ));
    assert!(
        !packet_is_tunnel_process_flow(&tcp_frame, &snapshot, FlowAccountingDirection::Outbound,),
        "TCP port must not match the UDP tunnel port set"
    );
}

#[test]
fn test_accounting_bails_out_when_no_tunnel_ports() {
    let snapshot = snapshot_with_tunnel_ports(&[], &[]);
    let frame = build_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(128, 116, 50, 100),
        51000,
        64000,
    );

    assert!(!packet_is_tunnel_process_flow(
        &frame,
        &snapshot,
        FlowAccountingDirection::Outbound,
    ));
}

#[test]
fn test_accounting_skips_non_initial_fragments() {
    let snapshot = snapshot_with_tunnel_ports(&[51000], &[]);
    let mut frame = build_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(128, 116, 50, 100),
        51000,
        64000,
    );
    // Fragment offset 1 (non-initial): no transport header in this fragment.
    let ip_start = 14;
    frame[ip_start + 6..ip_start + 8].copy_from_slice(&0x0001u16.to_be_bytes());

    assert!(!packet_is_tunnel_process_flow(
        &frame,
        &snapshot,
        FlowAccountingDirection::Outbound,
    ));
}

#[test]
fn test_throughput_stats_direct_counters_reset() {
    let stats = ThroughputStats::default();
    stats.add_tx(10);
    stats.add_rx(20);
    stats.add_direct_tx(30);
    stats.add_direct_rx(40);

    assert_eq!(stats.get_bytes_tx(), 10);
    assert_eq!(stats.get_bytes_rx(), 20);
    assert_eq!(stats.get_bytes_direct_tx(), 30);
    assert_eq!(stats.get_bytes_direct_rx(), 40);

    stats.reset();
    assert_eq!(stats.get_bytes_tx(), 0);
    assert_eq!(stats.get_bytes_rx(), 0);
    assert_eq!(stats.get_bytes_direct_tx(), 0);
    assert_eq!(stats.get_bytes_direct_rx(), 0);
}

#[test]
fn observed_non_doha_game_keeps_legacy_process_scoped_routing() {
    const JOB: &str = "7e1d6a98-18bf-441b-bb67-39aa07c728be";
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::vpn::game_destination::clear_for_session(JOB);
        }
    }
    let _reset = Reset;
    let ip = Ipv4Addr::new(18, 184, 7, 232);
    assert!(crate::vpn::game_destination::register(
        crate::vpn::game_destination::ObservedGame {
            ip,
            job_id: JOB.into(),
            location: None,
            region: None,
            prelaunch: false,
        }
    ));
    assert!(!crate::vpn::game_destination::routing_candidate(ip));
    assert!(should_relay_udp_for_mode(ip, 30000, Protocol::Udp, false));
    let src = Ipv4Addr::new(192, 168, 1, 100);
    let mut snapshot = ProcessSnapshot::empty(["roblox".into()].into_iter().collect());
    snapshot
        .connections
        .insert(ConnectionKey::new(src, 50000, Protocol::Udp), 1234);
    snapshot
        .pid_names
        .insert(1234, "robloxplayerbeta.exe".into());
    snapshot.tunnel_pids.insert(1234);
    // A low UDP port outside the speculative ranges needs the log-observed
    // fallback. High ports already qualify through the gameplay policy.
    let frame = build_ipv4_frame(17, src, ip, 50000, 30000);
    let mut cache = HashMap::new();
    assert!(should_route_to_vpn_with_routing_flags(
        &frame, &snapshot, &mut cache, false, true
    ));
    // Observing the destination must not admit a different application's socket.
    snapshot.tunnel_pids.clear();
    snapshot.pid_names.insert(1234, "browser.exe".into());
    cache.clear();
    assert!(!should_route_to_vpn_with_routing_flags(
        &frame, &snapshot, &mut cache, false, true
    ));
}

#[test]
fn test_should_route_snapshot_tunnels_udp() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50000;
    let dst_port = 55000;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(
        inline_cache.is_empty(),
        "Snapshot hit should not mutate cache"
    );
}

#[test]
fn test_should_route_snapshot_tunnels_udp_vlan_tagged_frame() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50000;
    let dst_port = 55000;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_vlan_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_should_route_snapshot_tunnels_udp_pppoe_frame() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 101);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50010;
    let dst_port = 55000;
    let pid = 4321;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_pppoe_ipv4_frame(false, 17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_should_route_snapshot_tunnels_udp_pppoe_frame_with_protocol_field_compression() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 111);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50110;
    let dst_port = 55000;
    let pid = 9876;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_pppoe_ipv4_frame(true, 17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_should_route_snapshot_tunnels_udp_llc_snap_frame() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 112);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50120;
    let dst_port = 55000;
    let pid = 8765;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_llc_snap_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_should_route_snapshot_tunnels_udp_raw_ipv4_packet() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 102);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50020;
    let dst_port = 55000;
    let pid = 6789;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let packet = build_raw_ipv4_packet(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &packet,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_should_route_fragmented_udp_reuses_first_fragment_decision() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 120);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 52000;
    let dst_port = 55000;
    let packet_id = 0x1234;
    let pid = 2468;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);
    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let first_fragment =
        build_ipv4_udp_fragment_frame(src_ip, dst_ip, src_port, dst_port, packet_id, 0, true);
    let next_fragment =
        build_ipv4_udp_fragment_frame(src_ip, dst_ip, src_port, dst_port, packet_id, 1, false);

    let mut inline_cache: InlineCache = HashMap::new();
    assert!(should_route_to_vpn_with_inline_cache(
        &first_fragment,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(should_route_to_vpn_with_inline_cache(
        &next_fragment,
        &snapshot,
        &mut inline_cache,
        false,
    ));
}

#[test]
fn test_should_route_non_initial_fragment_without_first_fragment_bypasses() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 121);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 52010;
    let dst_port = 443;
    let packet_id = 0x2234;
    let pid = 1357;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);
    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let next_fragment =
        build_ipv4_udp_fragment_frame(src_ip, dst_ip, src_port, dst_port, packet_id, 1, false);

    let mut inline_cache: InlineCache = HashMap::new();
    assert!(!should_route_to_vpn_with_inline_cache(
        &next_fragment,
        &snapshot,
        &mut inline_cache,
        false,
    ));
}

#[test]
fn tcp_fragment_tails_reuse_the_datagrams_route_instead_of_payload_ports() {
    let decisions = {
        let _lock = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
        struct ResetPins;
        impl Drop for ResetPins {
            fn drop(&mut self) {
                crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
            }
        }
        let _reset = ResetPins;
        let src = Ipv4Addr::new(192, 168, 1, 149);
        let dst = Ipv4Addr::new(128, 116, 47, 33);
        crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst]);
        let snapshot = ProcessSnapshot::empty(HashSet::new());
        let mut decisions = Vec::new();
        for (id, first_port, payload_port) in
            [(0x5a01_u16, 55000_u16, 56000_u16), (0x5a02, 56000, 55000)]
        {
            // Only port 55000 belongs to an established relayed flow. The
            // other flow goes direct. Tail payload must never be treated
            // as a new TCP header, even when it resembles that port.
            let mut cache = HashMap::from([(
                InlineCacheKey::Tcp(src, 55000, dst, 443),
                InlineCacheEntry::tcp(1),
            )]);
            let mut first = build_ipv4_tcp_frame_with_payload(src, dst, first_port, 443, &[0; 4]);
            first[18..20].copy_from_slice(&id.to_be_bytes());
            first[20..22].copy_from_slice(&0x2000_u16.to_be_bytes());
            let mut tail = build_ipv4_udp_fragment_frame(src, dst, 0, 0, id, 3, false);
            tail[23] = 6; // TCP, with no transport header in this fragment
            tail[34..36].copy_from_slice(&payload_port.to_be_bytes());
            tail[36..38].copy_from_slice(&443_u16.to_be_bytes());
            let first_route = should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
                &first,
                &snapshot,
                &mut cache,
                true,
                |_, _| None,
            );
            let tail_route = should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
                &tail,
                &snapshot,
                &mut cache,
                true,
                |_, _| panic!("tail has no TCP owner"),
            );
            decisions.push((first_route, tail_route));
        }
        decisions
    };
    assert_eq!(decisions, [(true, true), (false, false)]);
}

#[test]
fn test_fix_packet_checksums_preserves_udp_checksum_on_first_fragment() {
    let frame = build_ipv4_udp_fragment_frame(
        Ipv4Addr::new(192, 168, 1, 210),
        Ipv4Addr::new(128, 116, 20, 20),
        54000,
        51821,
        0x9911,
        0,
        true,
    );
    let ip_start = parse_ipv4_header_offset(&frame).expect("must parse ipv4 offset");
    let mut packet = frame[ip_start..].to_vec();
    let ihl = ((packet[0] & 0x0F) as usize) * 4;

    packet[10] = 0;
    packet[11] = 0;
    packet[ihl + 6] = 0x12;
    packet[ihl + 7] = 0x34;

    assert!(fix_packet_checksums(&mut packet));
    assert_eq!(
        u16::from_be_bytes([packet[ihl + 6], packet[ihl + 7]]),
        0x1234,
        "fragmented UDP packets must keep transport checksum untouched"
    );

    let mut header = packet[..ihl].to_vec();
    header[10] = 0;
    header[11] = 0;
    let expected_ip = calculate_ip_checksum(&header);
    assert_eq!(u16::from_be_bytes([packet[10], packet[11]]), expected_ip);
}

#[test]
fn test_clamp_tcp_mss_for_relay_reduces_syn_mss() {
    let mut packet = vec![0u8; 44];
    packet[0] = 0x45; // IPv4, 20-byte IP header
    packet[2..4].copy_from_slice(&(44u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 6; // TCP
    packet[12..16].copy_from_slice(&Ipv4Addr::new(192, 168, 1, 10).octets());
    packet[16..20].copy_from_slice(&Ipv4Addr::new(128, 116, 50, 100).octets());

    let tcp = 20;
    packet[tcp..tcp + 2].copy_from_slice(&53000u16.to_be_bytes());
    packet[tcp + 2..tcp + 4].copy_from_slice(&443u16.to_be_bytes());
    packet[tcp + 12] = 6u8 << 4; // 24-byte TCP header
    packet[tcp + 13] = 0x02; // SYN
    packet[tcp + 20] = 2; // MSS
    packet[tcp + 21] = 4;
    packet[tcp + 22..tcp + 24].copy_from_slice(&1460u16.to_be_bytes());

    assert!(clamp_tcp_mss_for_relay(&mut packet, 1464));
    assert_eq!(
        u16::from_be_bytes([packet[tcp + 22], packet[tcp + 23]]),
        1200
    );
}

#[test]
fn test_clamp_tcp_mss_for_relay_keeps_safe_syn_mss() {
    let mut packet = vec![0u8; 44];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(44u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&Ipv4Addr::new(192, 168, 1, 10).octets());
    packet[16..20].copy_from_slice(&Ipv4Addr::new(128, 116, 50, 100).octets());

    let tcp = 20;
    packet[tcp..tcp + 2].copy_from_slice(&53000u16.to_be_bytes());
    packet[tcp + 2..tcp + 4].copy_from_slice(&443u16.to_be_bytes());
    packet[tcp + 12] = 6u8 << 4;
    packet[tcp + 13] = 0x02; // SYN
    packet[tcp + 20] = 2;
    packet[tcp + 21] = 4;
    packet[tcp + 22..tcp + 24].copy_from_slice(&1200u16.to_be_bytes());

    assert!(!clamp_tcp_mss_for_relay(&mut packet, 1464));
    assert_eq!(
        u16::from_be_bytes([packet[tcp + 22], packet[tcp + 23]]),
        1200
    );
}

#[test]
fn test_clamp_tcp_mss_for_relay_ignores_non_syn_tcp() {
    let mut packet = vec![0u8; 44];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(44u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&Ipv4Addr::new(192, 168, 1, 10).octets());
    packet[16..20].copy_from_slice(&Ipv4Addr::new(128, 116, 50, 100).octets());

    let tcp = 20;
    packet[tcp..tcp + 2].copy_from_slice(&53000u16.to_be_bytes());
    packet[tcp + 2..tcp + 4].copy_from_slice(&443u16.to_be_bytes());
    packet[tcp + 12] = 6u8 << 4;
    packet[tcp + 13] = 0x10; // ACK, not SYN
    packet[tcp + 20] = 2;
    packet[tcp + 21] = 4;
    packet[tcp + 22..tcp + 24].copy_from_slice(&1460u16.to_be_bytes());

    assert!(!clamp_tcp_mss_for_relay(&mut packet, 1464));
    assert_eq!(
        u16::from_be_bytes([packet[tcp + 22], packet[tcp + 23]]),
        1460
    );
}

#[test]
fn test_fix_packet_checksums_preserves_non_initial_fragment_payload() {
    let frame = build_ipv4_udp_fragment_frame(
        Ipv4Addr::new(192, 168, 1, 211),
        Ipv4Addr::new(128, 116, 21, 21),
        54001,
        51821,
        0x9912,
        1,
        false,
    );
    let ip_start = parse_ipv4_header_offset(&frame).expect("must parse ipv4 offset");
    let mut packet = frame[ip_start..].to_vec();
    let ihl = ((packet[0] & 0x0F) as usize) * 4;

    packet[10] = 0;
    packet[11] = 0;
    packet[ihl + 6] = 0xBE;
    packet[ihl + 7] = 0xEF;

    assert!(fix_packet_checksums(&mut packet));
    assert_eq!(
        [packet[ihl + 6], packet[ihl + 7]],
        [0xBE, 0xEF],
        "non-initial fragments must not be treated like UDP headers"
    );

    let mut header = packet[..ihl].to_vec();
    header[10] = 0;
    header[11] = 0;
    let expected_ip = calculate_ip_checksum(&header);
    assert_eq!(u16::from_be_bytes([packet[10], packet[11]]), expected_ip);
}

#[test]
fn test_fix_packet_checksums_uses_ipv4_total_len_for_udp_checksum() {
    let mut packet = build_raw_ipv4_packet(
        17,
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        53000,
        54000,
    );
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    packet[ihl + 4..ihl + 6].copy_from_slice(&8u16.to_be_bytes());
    packet[ihl + 6] = 0;
    packet[ihl + 7] = 0;

    packet.extend_from_slice(&[0xA5; 12]); // trailing bytes outside IPv4 total_length

    let mut expected_packet = packet[..28].to_vec();
    expected_packet[ihl + 6] = 0;
    expected_packet[ihl + 7] = 0;
    let expected_udp = calculate_udp_checksum(&expected_packet, ihl);

    assert!(fix_packet_checksums(&mut packet));
    assert_eq!(
        u16::from_be_bytes([packet[ihl + 6], packet[ihl + 7]]),
        expected_udp
    );
}

#[test]
fn test_ipv4_is_fragment_short_packet_is_safe_false() {
    assert!(!ipv4_is_fragment(&[0u8; 7]));
}

#[test]
fn test_fix_packet_checksums_uses_ipv4_total_len_for_tcp_checksum() {
    let mut packet = build_raw_ipv4_packet(
        6,
        Ipv4Addr::new(10, 1, 0, 1),
        Ipv4Addr::new(10, 1, 0, 2),
        53100,
        54100,
    );
    packet.resize(40, 0);
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());

    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    packet[ihl + 12] = 0x50; // data offset: 5 (20-byte TCP header)
    packet[ihl + 16] = 0;
    packet[ihl + 17] = 0;

    packet.extend_from_slice(&[0x5A; 12]); // bytes outside IPv4 total_length

    let mut expected_packet = packet[..40].to_vec();
    expected_packet[ihl + 16] = 0;
    expected_packet[ihl + 17] = 0;
    let expected_tcp = calculate_tcp_checksum(&expected_packet, ihl);

    assert!(fix_packet_checksums(&mut packet));
    assert_eq!(
        u16::from_be_bytes([packet[ihl + 16], packet[ihl + 17]]),
        expected_tcp
    );
}

#[test]
fn test_select_worker_id_for_outbound_packet_handles_short_pppoe_tail_fragment() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 140);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 53000;
    let dst_port = 55000;
    let packet_id = 0x4242;
    let pid = 9001;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);
    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();
    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let first_fragment = build_pppoe_ipv4_udp_fragment_frame(
        false, src_ip, dst_ip, src_port, dst_port, packet_id, 0, true, 8,
    );
    let short_tail_fragment = build_pppoe_ipv4_udp_fragment_frame(
        false, src_ip, dst_ip, src_port, dst_port, packet_id, 1, false, 3,
    );

    let mut inline_cache: InlineCache = HashMap::new();
    assert!(should_route_to_vpn_with_inline_cache(
        &first_fragment,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(
        parse_ports(&short_tail_fragment).is_none(),
        "legacy parse_ports-only reader dispatch would bypass this PPPoE tail fragment"
    );
    assert!(should_route_to_vpn_with_inline_cache(
        &short_tail_fragment,
        &snapshot,
        &mut inline_cache,
        false,
    ));

    let worker = select_worker_id_for_outbound_packet(&short_tail_fragment, 4);
    assert!(
        worker.is_some(),
        "reader dispatch should keep routed PPPoE tail fragments on the tunnel path"
    );
}

#[test]
fn dead_relay_reader_respects_drop_policy_and_captured_connection_safety() {
    let relay = super::super::udp_relay::UdpRelay::new("127.0.0.1:9".parse().unwrap()).unwrap();
    relay.relay_health_arc().store(
        super::super::udp_relay::RelayHealthState::Dead as u8,
        Ordering::Relaxed,
    );
    let local = Ipv4Addr::new(192, 168, 1, 200);
    let regular = Ipv4Addr::new(128, 116, 47, 3);
    let cloud = Ipv4Addr::new(34, 18, 186, 248);
    let packets = [
        (
            build_ipv4_tcp_frame_with_flags(local, regular, 55000, 443, 0x10),
            QueueOverflowMode::Bypass,
            ReaderTunnelAction::Consumed,
        ),
        (
            build_ipv4_frame(17, local, cloud, 55000, 55001),
            QueueOverflowMode::Bypass,
            ReaderTunnelAction::Consumed,
        ),
        (
            build_ipv4_frame(17, local, regular, 55000, 55001),
            QueueOverflowMode::Drop,
            ReaderTunnelAction::Consumed,
        ),
        (
            build_ipv4_frame(17, local, Ipv4Addr::new(203, 0, 113, 10), 55000, 123),
            QueueOverflowMode::Bypass,
            ReaderTunnelAction::BypassPhysical,
        ),
    ];
    let stats = WorkerStats::default();
    let throughput = ThroughputStats::default();
    let detected = parking_lot::RwLock::new(std::collections::HashSet::new());
    for (mut packet, mode, expected) in packets {
        let total = (packet.len() - 14) as u16;
        packet[16..18].copy_from_slice(&total.to_be_bytes());
        assert!(forwardable_tunnel_ip_packet(&packet).is_some());
        assert_eq!(
            forward_tunneled_packet_from_reader(
                &packet,
                &relay,
                &stats,
                &throughput,
                &detected,
                None,
                mode
            ),
            expected,
            "dead-relay fallback must follow the same rules as queue pressure"
        );
    }
    assert_eq!(relay.stats().0, 0);
}

#[test]
fn udp_https_speculation_respects_normal_mode_and_country_ban_browser_signin() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    use crate::roblox_proxy::hosts;
    hosts::clear_active_bootstrap_ips_for_test();
    let local = Ipv4Addr::new(192, 168, 1, 200);
    let dst = Ipv4Addr::new(128, 116, 47, 3);
    let quic = build_ipv4_frame(17, local, dst, 55000, 443);
    let game = build_ipv4_frame(17, local, dst, 55000, 55001);
    let empty = ProcessSnapshot::empty(HashSet::new());
    let normal_unknown =
        should_route_to_vpn_with_inline_cache(&quic, &empty, &mut InlineCache::new(), false);
    let normal_game =
        should_route_to_vpn_with_inline_cache(&game, &empty, &mut InlineCache::new(), false);
    let mut browser = ProcessSnapshot::empty(HashSet::new());
    browser
        .connections
        .insert(ConnectionKey::new(local, 55000, Protocol::Udp), 5678);
    browser.pid_names.insert(5678, "chrome.exe".into());
    let normal_browser =
        should_route_to_vpn_with_inline_cache(&quic, &browser, &mut InlineCache::new(), false);
    hosts::set_country_ban_bypass_routing_for_test(true);
    let bypass_unknown =
        should_route_to_vpn_with_inline_cache(&quic, &empty, &mut InlineCache::new(), false);
    let bypass_browser =
        should_route_to_vpn_with_inline_cache(&quic, &browser, &mut InlineCache::new(), false);
    hosts::clear_active_bootstrap_ips_for_test();
    assert!(
        !normal_unknown,
        "normal-mode QUIC must stay direct even before its owner appears"
    );
    assert!(!normal_browser);
    assert!(
        normal_game,
        "gameplay's first-packet fallback remains available"
    );
    assert!(
        bypass_unknown && bypass_browser,
        "country-ban Roblox browser sign-in remains available"
    );
}

#[test]
fn known_other_udp_owner_cannot_borrow_roblox_port_ownership() {
    let roblox_ip = Ipv4Addr::new(10, 2, 0, 2);
    let other_ip = Ipv4Addr::new(192, 168, 1, 200);
    let destination = Ipv4Addr::new(128, 116, 47, 33);
    let port = 55000;
    let mut snapshot = ProcessSnapshot::empty(HashSet::new());
    snapshot
        .connections
        .insert(ConnectionKey::new(roblox_ip, port, Protocol::Udp), 1234);
    snapshot.tunnel_pids.insert(1234);
    snapshot.tunnel_udp_ports.insert(port);
    snapshot
        .pid_names
        .insert(1234, "RobloxPlayerBeta.exe".into());
    snapshot.pid_names.insert(5678, "unrelated-app.exe".into());
    let packet = build_ipv4_frame(17, other_ip, destination, port, 55001);
    for owner_ip in [other_ip, Ipv4Addr::UNSPECIFIED] {
        let key = ConnectionKey::new(owner_ip, port, Protocol::Udp);
        snapshot.connections.insert(key.clone(), 5678);
        for warm in [false, true] {
            let mut cache = InlineCache::new();
            if warm {
                // An older positive hint cannot override a published owner.
                cache.insert(InlineCacheKey::Udp(other_ip, port), InlineCacheEntry::Udp);
            }
            let borrowed =
                should_route_to_vpn_with_inline_cache(&packet, &snapshot, &mut cache, false);
            assert!(
                !borrowed,
                "known unrelated owner at {owner_ip} borrowed Roblox's port (warm={warm})"
            );
            assert!(cache.is_empty());
        }
        snapshot.connections.remove(&key);
    }
    // Preserve the intended address-drift fallback when ownership is unknown.
    assert!(should_route_to_vpn_with_inline_cache(
        &packet,
        &snapshot,
        &mut InlineCache::new(),
        false
    ));
    let roblox = build_ipv4_frame(17, roblox_ip, destination, port, 55001);
    assert!(should_route_to_vpn_with_inline_cache(
        &roblox,
        &snapshot,
        &mut InlineCache::new(),
        false
    ));
}

#[test]
fn captured_game_udp_never_bypasses_on_queue_pressure() {
    let local = Ipv4Addr::new(192, 168, 1, 200);
    for (remote, port) in [
        (Ipv4Addr::new(128, 116, 47, 33), 55001),
        (Ipv4Addr::new(34, 18, 186, 248), 12345),
        (Ipv4Addr::new(203, 0, 113, 10), 55001),
        (Ipv4Addr::new(203, 0, 113, 10), 3478),
    ] {
        let packet = build_ipv4_frame(17, local, remote, 55000, port);
        assert_eq!(
            queue_overflow_action(QueueOverflowMode::Bypass, &packet),
            QueueFullAction::Drop,
            "captured gameplay cannot start direct or change source at {remote}:{port}"
        );
    }
}

#[test]
fn captured_tcp_queue_pressure_never_switches_a_connection_direct() {
    let local = Ipv4Addr::new(192, 168, 1, 200);
    let remote = Ipv4Addr::new(128, 116, 47, 3);
    for flags in [0x02, 0x10, 0x18, 0x11, 0x04] {
        let packet = build_ipv4_tcp_frame_with_flags(local, remote, 55000, 443, flags);
        assert_eq!(
            queue_overflow_action(QueueOverflowMode::Bypass, &packet),
            QueueFullAction::Drop,
            "a captured TCP flow must retain its source path for flags {flags:#x}"
        );
    }
}

#[test]
fn fallback_drops_cloud_game_packets_and_unparseable_frames() {
    let cloud = build_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 200),
        Ipv4Addr::new(34, 18, 186, 248),
        55000,
        55001,
    );
    assert_eq!(
        queue_overflow_action(QueueOverflowMode::Bypass, &cloud),
        QueueFullAction::Drop
    );
    assert_eq!(
        queue_overflow_action(QueueOverflowMode::Bypass, &[0; 10]),
        QueueFullAction::Drop
    );
}

#[test]
fn queue_overflow_bypass_keeps_eligible_non_game_udp() {
    let frame = build_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 200),
        Ipv4Addr::new(203, 0, 113, 10),
        53010,
        123,
    );

    assert!(!is_ipv4_fragment(&frame));
    assert_eq!(
        queue_overflow_action(QueueOverflowMode::Bypass, &frame),
        QueueFullAction::Bypass
    );
}

#[test]
fn test_queue_overflow_action_bypass_drops_fragmented_pppoe_packets() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 201);
    let dst_ip = Ipv4Addr::new(128, 116, 40, 40);
    let src_port = 53011;
    let dst_port = 54011;
    let packet_id = 0x9898;

    let first_fragment = build_pppoe_ipv4_udp_fragment_frame(
        false, src_ip, dst_ip, src_port, dst_port, packet_id, 0, true, 8,
    );
    let tail_fragment = build_pppoe_ipv4_udp_fragment_frame(
        false, src_ip, dst_ip, src_port, dst_port, packet_id, 1, false, 3,
    );

    assert!(is_ipv4_fragment(&first_fragment));
    assert!(is_ipv4_fragment(&tail_fragment));
    assert_eq!(
        queue_overflow_action(QueueOverflowMode::Bypass, &first_fragment),
        QueueFullAction::Drop
    );
    assert_eq!(
        queue_overflow_action(QueueOverflowMode::Bypass, &tail_fragment),
        QueueFullAction::Drop
    );
}

#[test]
fn test_queue_overflow_action_drop_mode_always_drops() {
    let frame = build_ipv4_frame(
        17,
        Ipv4Addr::new(192, 168, 1, 202),
        Ipv4Addr::new(128, 116, 41, 41),
        53012,
        54012,
    );
    assert_eq!(
        queue_overflow_action(QueueOverflowMode::Drop, &frame),
        QueueFullAction::Drop
    );
}

#[test]
fn test_auto_routing_packet_action_holds_new_game_server_packet() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    router.set_lookup_channel(tx);

    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let frame = build_ipv4_frame(17, Ipv4Addr::new(192, 168, 1, 210), dst_ip, 53020, 54020);

    assert_eq!(
        auto_routing_packet_action(&frame, Some(&router), true),
        AutoRoutingPacketAction::Hold
    );
    assert!(router.is_lookup_pending(dst_ip));
    let (queued_ip, generation, _session_epoch) = rx.try_recv().expect("lookup should be queued");
    assert_eq!(queued_ip, dst_ip);
    assert_eq!(generation, 1);
}

#[test]
fn test_auto_routing_packet_action_ignores_roblox_tcp_api_packet() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    router.set_lookup_channel(tx);

    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let frame = build_ipv4_frame(6, Ipv4Addr::new(192, 168, 1, 210), dst_ip, 53020, 443);

    assert_eq!(
        auto_routing_packet_action(&frame, Some(&router), true),
        AutoRoutingPacketAction::Pass
    );
    assert!(rx.try_recv().is_err());
    assert!(!router.is_lookup_pending(dst_ip));
}

#[test]
fn test_auto_routing_packet_action_ignores_low_port_udp_to_roblox_range() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    router.set_lookup_channel(tx);

    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let frame = build_ipv4_frame(17, Ipv4Addr::new(192, 168, 1, 210), dst_ip, 53020, 3478);

    assert_eq!(
        auto_routing_packet_action(&frame, Some(&router), true),
        AutoRoutingPacketAction::Pass
    );
    assert!(rx.try_recv().is_err());
    assert!(!router.is_lookup_pending(dst_ip));
}

#[test]
fn test_auto_routing_packet_action_holds_pending_tail_fragment_without_evaluating() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    router.set_lookup_channel(tx);

    let src_ip = Ipv4Addr::new(192, 168, 1, 211);
    let dst_ip = Ipv4Addr::new(128, 116, 51, 100);
    router.evaluate_game_server(dst_ip);
    let _ = rx.try_recv().expect("lookup should be queued");

    let tail_fragment =
        build_ipv4_udp_fragment_frame(src_ip, dst_ip, 53021, 54021, 0x5151, 1, false);

    assert_eq!(
        auto_routing_packet_action(&tail_fragment, Some(&router), false),
        AutoRoutingPacketAction::Hold
    );
    assert!(
        rx.try_recv().is_err(),
        "tail fragment must not enqueue another lookup"
    );
}

#[test]
fn test_auto_routing_packet_action_does_not_hold_without_lookup_channel() {
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    let dst_ip = Ipv4Addr::new(128, 116, 52, 100);
    let frame = build_ipv4_frame(17, Ipv4Addr::new(192, 168, 1, 212), dst_ip, 53022, 54022);

    assert_eq!(
        auto_routing_packet_action(&frame, Some(&router), true),
        AutoRoutingPacketAction::Pass
    );
    assert!(!router.is_lookup_pending(dst_ip));
}

#[test]
fn test_auto_routing_packet_action_ignores_similar_non_roblox_destination() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    router.set_lookup_channel(tx);

    let dst_ip = Ipv4Addr::new(128, 117, 50, 100);
    let frame = build_ipv4_frame(17, Ipv4Addr::new(192, 168, 1, 213), dst_ip, 53023, 54023);

    assert_eq!(
        auto_routing_packet_action(&frame, Some(&router), true),
        AutoRoutingPacketAction::Pass
    );
    assert!(rx.try_recv().is_err());
    assert!(!router.is_lookup_pending(dst_ip));
}

#[test]
fn test_auto_routing_packet_action_ignores_roblox_infrastructure_destination() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let router = Arc::new(crate::vpn::auto_routing::AutoRouter::new(true, "singapore"));
    router.set_lookup_channel(tx);

    let dst_ip = Ipv4Addr::new(23, 173, 192, 10);
    let frame = build_ipv4_frame(17, Ipv4Addr::new(192, 168, 1, 214), dst_ip, 53024, 55000);

    assert_eq!(
        auto_routing_packet_action(&frame, Some(&router), true),
        AutoRoutingPacketAction::Pass
    );
    assert!(rx.try_recv().is_err());
    assert!(!router.is_lookup_pending(dst_ip));
}

#[test]
fn test_should_route_port_fallback_tunnels_when_ip_cache_misses() {
    let cached_ip = Ipv4Addr::new(10, 10, 10, 10);
    let packet_ip = Ipv4Addr::new(10, 10, 10, 11);
    let dst_ip = Ipv4Addr::new(203, 0, 113, 10);
    let src_port = 53000;
    let dst_port = 55000;
    let pid = 5555;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(cached_ip, src_port, Protocol::Udp), pid);
    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: [src_port].into_iter().collect(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, packet_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Udp(packet_ip, src_port)));
}

#[test]
fn test_should_route_port_fallback_does_not_tunnel_non_tunnel_pid() {
    let cached_ip = Ipv4Addr::new(10, 20, 30, 40);
    let packet_ip = Ipv4Addr::new(10, 20, 30, 41);
    let dst_ip = Ipv4Addr::new(203, 0, 113, 11);
    let src_port = 53100;
    let dst_port = 42000;
    let pid = 9999;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(cached_ip, src_port, Protocol::Udp), pid);

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, packet_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(!inline_cache.contains_key(&InlineCacheKey::Udp(packet_ip, src_port)));
}

#[test]
fn test_live_udp_flow_routes_across_encapsulation_matrix() {
    let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP server");
    server
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("set server timeout");
    let server_addr = server.local_addr().expect("server local addr");

    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP client");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("set client timeout");
    client.connect(server_addr).expect("connect UDP client");

    let payload = b"swifttunnel-traffic-matrix";
    let sent = client.send(payload).expect("send UDP payload");
    assert_eq!(sent, payload.len());

    let mut recv_buf = [0u8; 128];
    let (recv_len, recv_from) = server
        .recv_from(&mut recv_buf)
        .expect("receive UDP payload");
    assert_eq!(&recv_buf[..recv_len], payload);

    let ack = b"ok";
    server.send_to(ack, recv_from).expect("send UDP ack");
    let mut ack_buf = [0u8; 16];
    let ack_len = client.recv(&mut ack_buf).expect("receive UDP ack");
    assert_eq!(&ack_buf[..ack_len], ack);

    let src_addr = client.local_addr().expect("client local addr");
    let src_ip = match src_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => panic!("test expects IPv4 localhost"),
    };
    let dst_ip = match server_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => panic!("test expects IPv4 localhost"),
    };
    let src_port = src_addr.port();
    let dst_port = server_addr.port();

    let pid = std::process::id();
    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);
    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frames = [
        (
            "ethernet_ipv4",
            build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "single_vlan_ipv4",
            build_vlan_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "llc_snap_ipv4",
            build_llc_snap_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "pppoe_ipv4",
            build_pppoe_ipv4_frame(false, 17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "pppoe_ipv4_pfc",
            build_pppoe_ipv4_frame(true, 17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "ppp_ipv4",
            build_ppp_ipv4_packet(false, false, 17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "ppp_ipv4_pfc",
            build_ppp_ipv4_packet(false, true, 17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "ppp_ac_ipv4",
            build_ppp_ipv4_packet(true, false, 17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "ppp_ac_ipv4_pfc",
            build_ppp_ipv4_packet(true, true, 17, src_ip, dst_ip, src_port, dst_port),
        ),
        (
            "raw_ipv4",
            build_raw_ipv4_packet(17, src_ip, dst_ip, src_port, dst_port),
        ),
    ];

    for (name, frame) in frames {
        let mut inline_cache: InlineCache = HashMap::new();
        assert!(
            should_route_to_vpn_with_inline_cache(&frame, &snapshot, &mut inline_cache, false),
            "expected tunneled routing for {}",
            name
        );
    }
}

#[test]
fn test_should_route_snapshot_does_not_tunnel_tcp() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 50001;
    let dst_port = 55000;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::tcp(src_ip, src_port, dst_ip, dst_port), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(6, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_should_route_inline_cache_hit_tunnels_udp() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 40000;
    let dst_port = 3478;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(InlineCacheKey::Udp(src_ip, src_port), InlineCacheEntry::Udp);

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
}

#[test]
fn test_snapshot_refresh_keeps_captured_tcp_and_clears_udp_ownership() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(
        InlineCacheKey::Tcp(src_ip, 40000, Ipv4Addr::LOCALHOST, 443),
        InlineCacheEntry::tcp(1),
    );
    inline_cache.insert(InlineCacheKey::Udp(src_ip, 40001), InlineCacheEntry::Udp);

    prune_inline_cache_on_snapshot_refresh(
        &mut inline_cache,
        &ProcessSnapshot::empty(Default::default()),
    );

    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        40000,
        Ipv4Addr::LOCALHOST,
        443
    )));
    assert!(!inline_cache.contains_key(&InlineCacheKey::Udp(src_ip, 40001)));

    prune_inline_cache_on_snapshot_refresh(
        &mut inline_cache,
        &ProcessSnapshot::empty(Default::default()),
    );
    assert_eq!(inline_cache.len(), 1);
}

#[test]
fn captured_syn_retransmission_keeps_its_route_but_a_new_sequence_reclassifies() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    use crate::roblox_proxy::hosts;
    hosts::clear_active_bootstrap_ips_for_test();
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(128, 116, 50, 100);
    hosts::set_active_bootstrap_ips_for_test([dst]);
    let mut snapshot = ProcessSnapshot::empty(HashSet::new());
    snapshot.tunnel_pids.insert(1234);
    let mut syn = build_ipv4_tcp_frame_with_flags(src, dst, 40000, 443, 0x02);
    syn[38..42].copy_from_slice(&0x11223344u32.to_be_bytes());
    let mut cache = InlineCache::new();
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn,
            &snapshot,
            &mut cache,
            true,
            |_, _| Some(1234),
            |_| Some("RobloxPlayerBeta.exe".into())
        )
    );
    hosts::clear_active_bootstrap_ips_for_test();
    let retransmission = should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
        &syn,
        &snapshot,
        &mut cache,
        true,
        |_, _| None,
        |_| None,
    );
    let after_opt_out = should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
        &syn,
        &snapshot,
        &mut cache,
        false,
        |_, _| None,
        |_| None,
    );
    let mut recycled = syn.clone();
    recycled[38..42].copy_from_slice(&0x55667788u32.to_be_bytes());
    let new_flow = should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
        &recycled,
        &snapshot,
        &mut cache,
        true,
        |_, _| Some(1234),
        |_| Some("RobloxPlayerBeta.exe".into()),
    );
    hosts::clear_active_bootstrap_ips_for_test();
    assert!(
        retransmission,
        "a SYN retry cannot switch the source of its handshake"
    );
    assert!(
        after_opt_out,
        "API opt-out must not move a handshake already relayed"
    );
    assert!(
        !new_flow,
        "a recycled tuple with a different sequence obeys current policy"
    );
    assert!(cache.is_empty());
}

#[test]
fn captured_tcp_path_survives_destination_hints_dpi_confirmation_and_api_opt_out() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    use crate::roblox_proxy::hosts;
    hosts::clear_active_bootstrap_ips_for_test();
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(128, 116, 50, 100);
    let mut snapshot = ProcessSnapshot::empty(HashSet::new());
    snapshot.tunnel_pids.insert(1234);
    snapshot
        .connections
        .insert(ConnectionKey::tcp(src, 40000, dst, 443), 1234);
    let syn = build_ipv4_tcp_frame_with_flags(src, dst, 40000, 443, 0x02);
    let ack = build_ipv4_tcp_frame_with_flags(src, dst, 40000, 443, 0x10);
    let next_syn = build_ipv4_tcp_frame_with_flags(src, dst, 40001, 443, 0x02);
    let mut outcomes = Vec::new();
    for change in 0..4 {
        hosts::clear_active_bootstrap_ips_for_test();
        hosts::set_active_bootstrap_ips_for_test([dst]);
        let mut cache = InlineCache::new();
        assert!(
            should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
                &syn,
                &snapshot,
                &mut cache,
                true,
                |_, _| Some(1234),
                |_| Some("RobloxPlayerBeta.exe".into())
            )
        );
        let api = change != 3;
        match change {
            0 => {
                hosts::clear_active_bootstrap_ips_for_test();
            }
            1 => {
                hosts::clear_active_bootstrap_ips_for_test();
                assert!(hosts::learn_direct_only_bootstrap_ip(
                    "clientsettingscdn.roblox.com",
                    dst
                ));
            }
            2 => {
                hosts::clear_active_bootstrap_ips_for_test();
                hosts::set_country_ban_bypass_routing_for_test(true);
                hosts::set_dpi_evasion_confirmed(true);
            }
            _ => {}
        }
        prune_inline_cache_on_snapshot_refresh(
            &mut cache,
            &ProcessSnapshot::empty(Default::default()),
        );
        let kept = should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &ack,
            &snapshot,
            &mut cache,
            api,
            |_, _| Some(1234),
            |_| Some("RobloxPlayerBeta.exe".into()),
        );
        let fresh = should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &next_syn,
            &snapshot,
            &mut cache,
            api,
            |_, _| Some(1234),
            |_| Some("RobloxPlayerBeta.exe".into()),
        );
        outcomes.push((kept, fresh));
    }
    hosts::clear_active_bootstrap_ips_for_test();
    assert_eq!(
        outcomes,
        vec![(true, false); 4],
        "existing flows keep their relay; policy changes apply to new SYNs"
    );
}

#[test]
fn test_tcp_capture_survives_fin_retransmissions_and_half_close_acks() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40000;
    let dst_port = 443;
    let snapshot = ProcessSnapshot::empty(HashSet::new());
    let fin_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x11);
    let ack_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x10);
    let second_fin_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x11);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(
        InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port),
        InlineCacheEntry::tcp(1),
    );
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);

    assert!(should_route_to_vpn_with_inline_cache(
        &fin_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert_eq!(
        inline_cache.get(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)),
        Some(&InlineCacheEntry::tcp(1))
    );

    assert!(should_route_to_vpn_with_inline_cache(
        &ack_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert_eq!(
        inline_cache.get(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)),
        Some(&InlineCacheEntry::tcp(1))
    );

    assert!(should_route_to_vpn_with_inline_cache(
        &ack_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert_eq!(
        inline_cache.get(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)),
        Some(&InlineCacheEntry::tcp(1))
    );

    assert!(should_route_to_vpn_with_inline_cache(
        &second_fin_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert_eq!(
        inline_cache.get(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)),
        Some(&InlineCacheEntry::tcp(1)),
        "a retransmitted FIN must not discard the captured path"
    );
    assert!(should_route_to_vpn_with_inline_cache(
        &ack_frame,
        &snapshot,
        &mut inline_cache,
        true
    ));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_inline_cache_hit_evicts_rst_after_routing() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40000;
    let dst_port = 443;
    let snapshot = ProcessSnapshot::empty(HashSet::new());
    let rst_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x14);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(
        InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port),
        InlineCacheEntry::tcp(1),
    );
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);

    assert!(should_route_to_vpn_with_inline_cache(
        &rst_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(!inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_capture_after_fin_reclassifies_a_new_sequence() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(203, 0, 113, 20);
    let src_port = 40000;
    let dst_port = 443;
    let snapshot = ProcessSnapshot::empty(HashSet::new());
    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(
        InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port),
        InlineCacheEntry::tcp(1),
    );

    let fin = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x11);
    assert!(should_route_to_vpn_with_inline_cache(
        &fin,
        &snapshot,
        &mut inline_cache,
        true
    ));
    assert!(!should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(!inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));
}

#[test]
fn test_tcp_capture_reclassifies_a_new_sequence() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(203, 0, 113, 20);
    let src_port = 40000;
    let dst_port = 443;
    let snapshot = ProcessSnapshot::empty(HashSet::new());
    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(
        InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port),
        InlineCacheEntry::tcp(1),
    );

    assert!(!should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(!inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));
}

#[test]
fn test_should_route_bypasses_dns_even_for_inline_cache_hit() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 40000;
    let dst_port = DNS_PORT;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();
    inline_cache.insert(InlineCacheKey::Udp(src_ip, src_port), InlineCacheEntry::Udp);

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
}

#[test]
fn test_should_route_speculative_game_server_caches_and_tunnels() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40001;
    let dst_port = 55000;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(
        inline_cache.contains_key(&InlineCacheKey::Udp(src_ip, src_port)),
        "Speculative tunnel should seed the inline cache"
    );
}

#[test]
fn test_should_route_non_game_does_not_cache() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 40002;
    let dst_port = 55000;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_queue_overflow_mode_defaults_to_bypass() {
    let interceptor = ParallelInterceptor::new(Vec::new());
    assert_eq!(
        QueueOverflowMode::from_u8(interceptor.queue_overflow_mode.load(Ordering::Relaxed)),
        QueueOverflowMode::Bypass
    );
}

#[test]
fn test_queue_overflow_mode_updates_to_drop() {
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.set_queue_overflow_mode(QueueOverflowMode::Drop);
    assert_eq!(
        QueueOverflowMode::from_u8(interceptor.queue_overflow_mode.load(Ordering::Relaxed)),
        QueueOverflowMode::Drop
    );
}

#[test]
fn test_disable_ipv6_skips_when_adapter_name_missing() {
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor
        .disable_ipv6_with_filter_installer(|_| panic!("installer should not be called"))
        .unwrap();
    assert!(!interceptor.ipv6_was_disabled);
}

// The IPv6 block filter shape, prefix coverage, and table merge/removal
// behavior are tested in `super::ipv6_recovery`, where the filter
// builders now live.

#[test]
fn test_disable_ipv6_skips_winpkfilter_when_selected_adapter_has_no_ipv6() {
    let _guard = crate::vpn::ipv6_recovery::IPV6_MARKER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    delete_ipv6_marker();
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_name = Some("\\DEVICE\\{ETHERNET}".to_string());
    interceptor.physical_adapter_friendly_name = Some("Ethernet".to_string());
    interceptor.physical_adapter_if_index = Some(42);

    let installer_calls = std::cell::Cell::new(0);
    interceptor
        .disable_ipv6_with_filter_installer_and_probe(
            |_| {
                installer_calls.set(installer_calls.get() + 1);
                Err("installer should not be called".to_string())
            },
            |if_index| {
                assert_eq!(if_index, 42);
                Some(false)
            },
        )
        .unwrap();

    assert_eq!(installer_calls.get(), 0);
    assert!(!interceptor.ipv6_was_disabled);
    delete_ipv6_marker();
}

#[test]
fn test_disable_ipv6_skip_preserves_existing_restore_state() {
    let _guard = crate::vpn::ipv6_recovery::IPV6_MARKER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    delete_ipv6_marker();
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_name = Some("\\DEVICE\\{ETHERNET}".to_string());
    interceptor.physical_adapter_friendly_name = Some("Ethernet".to_string());
    interceptor.physical_adapter_if_index = Some(42);
    interceptor.ipv6_was_disabled = true;

    interceptor
        .disable_ipv6_with_filter_installer_and_probe(
            |_| panic!("installer should not be called"),
            |if_index| {
                assert_eq!(if_index, 42);
                Some(false)
            },
        )
        .unwrap();

    assert!(interceptor.ipv6_was_disabled);
    delete_ipv6_marker();
}

#[test]
fn test_disable_ipv6_probe_true_installs_winpkfilter_block() {
    let _guard = crate::vpn::ipv6_recovery::IPV6_MARKER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    delete_ipv6_marker();
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_name = Some("\\DEVICE\\{ETHERNET}".to_string());
    interceptor.physical_adapter_friendly_name = Some("Ethernet".to_string());
    interceptor.physical_adapter_if_index = Some(42);

    let installer_calls = std::cell::Cell::new(0);
    interceptor
        .disable_ipv6_with_filter_installer_and_probe(
            |physical_name| {
                installer_calls.set(installer_calls.get() + 1);
                assert_eq!(physical_name, "\\DEVICE\\{ETHERNET}");
                Ok(())
            },
            |if_index| {
                assert_eq!(if_index, 42);
                Some(true)
            },
        )
        .unwrap();

    assert_eq!(installer_calls.get(), 1);
    assert!(interceptor.ipv6_was_disabled);
    delete_ipv6_marker();
}

#[test]
fn test_disable_ipv6_probe_unknown_still_attempts_winpkfilter_block() {
    let _guard = crate::vpn::ipv6_recovery::IPV6_MARKER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    delete_ipv6_marker();
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_name = Some("\\DEVICE\\{ETHERNET}".to_string());
    interceptor.physical_adapter_friendly_name = Some("Ethernet".to_string());
    interceptor.physical_adapter_if_index = Some(42);

    let installer_calls = std::cell::Cell::new(0);
    let cleanup_calls = std::cell::Cell::new(0);
    let error = interceptor
        .disable_ipv6_with_filter_dependencies(
            |_| {
                installer_calls.set(installer_calls.get() + 1);
                Err("WinpkFilter driver rejected static filter table".to_string())
            },
            |if_index| {
                assert_eq!(if_index, 42);
                None
            },
            || {
                cleanup_calls.set(cleanup_calls.get() + 1);
                Ok(())
            },
        )
        .expect_err("unknown IPv6 probe must not skip the WinpkFilter block");

    assert_eq!(installer_calls.get(), 1);
    assert_eq!(cleanup_calls.get(), 1);
    assert!(error.to_string().contains("WinpkFilter IPv6 block filters"));
    assert!(!interceptor.ipv6_was_disabled);
    delete_ipv6_marker();
}

#[test]
fn test_choose_adapter_operational_name_prefers_alias_over_description() {
    let name = choose_adapter_operational_name(
        Some("Ethernet 2".to_string()),
        Some("Realtek PCIe GbE Family Controller #2".to_string()),
        None,
    );

    assert_eq!(name, "Ethernet 2");
}

#[test]
fn test_choose_adapter_operational_name_falls_back_to_legacy_description() {
    let name = choose_adapter_operational_name(
        Some("   ".to_string()),
        Some("Realtek PCIe GbE Family Controller #2".to_string()),
        None,
    );

    assert_eq!(name, "Realtek PCIe GbE Family Controller #2");
}

#[test]
fn test_disable_ipv6_sets_flag_on_success() {
    let _guard = crate::vpn::ipv6_recovery::IPV6_MARKER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    delete_ipv6_marker();
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_name = Some("\\DEVICE\\{ETHERNET}".to_string());
    interceptor.physical_adapter_friendly_name = Some("Ethernet".to_string());
    interceptor
        .disable_ipv6_with_filter_installer(|_| Ok(()))
        .unwrap();
    assert!(interceptor.ipv6_was_disabled);
    delete_ipv6_marker();
}

#[test]
fn test_disable_ipv6_failure_preserves_restore_state() {
    let _guard = crate::vpn::ipv6_recovery::IPV6_MARKER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    delete_ipv6_marker();
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_name = Some("\\DEVICE\\{ETHERNET}".to_string());
    interceptor.physical_adapter_friendly_name = Some("Ethernet".to_string());
    let error = interceptor
        .disable_ipv6_with_filter_dependencies(
            |_| Err("Access is denied.".to_string()),
            |_| Some(true),
            || Err("Driver unavailable during cleanup.".to_string()),
        )
        .expect_err("IPv6 block failure must abort connect");

    assert!(error.to_string().contains("Access is denied."));
    assert!(error.to_string().contains("Recovery remains pending"));
    assert!(interceptor.ipv6_was_disabled);
    assert!(crate::vpn::ipv6_recovery::read_ipv6_marker().is_some());
    // The simulated failed cleanup must not invoke the real driver from Drop.
    interceptor.ipv6_was_disabled = false;
    delete_ipv6_marker();
}

#[test]
fn test_summarize_command_failure_uses_exit_code_when_output_is_empty() {
    let output = CommandRunOutput {
        success: false,
        timed_out: false,
        exit_code: Some(1),
        stdout: String::new(),
        stderr: String::new(),
    };

    assert_eq!(
        output.summarize_failure(8, "PowerShell"),
        "PowerShell exited with code 1 without emitting an error message."
    );
}

#[test]
fn test_build_ensure_winpkfilter_binding_script_resolves_hint_by_name_or_description() {
    let script = ParallelInterceptor::build_ensure_winpkfilter_binding_script(
        None,
        Some("Intel(R) Wi-Fi 6E AX211 160MHz"),
    )
    .unwrap();

    assert!(script.contains("Add-BindingCandidate $candidates 'Name' $adapterHint"));
    assert!(
        script.contains("Add-BindingCandidate $candidates 'InterfaceDescription' $adapterHint")
    );
    assert!(script.contains("Enable-NetAdapterBinding -InputObject $binding"));
    assert!(script.contains("winpkfilter_binding_validation_failed"));
}

#[cfg(windows)]
#[test]
fn binding_repair_uses_exact_instances_and_readonly_checks_do_not_start_services() {
    for (mode, index, hint, repair, success, marker) in [
        (
            "normal",
            None,
            "Ethernet [1]*",
            true,
            true,
            "binding enabled on adapter",
        ),
        (
            "normal",
            Some(9),
            "unused hint",
            true,
            true,
            "binding enabled on adapter",
        ),
        (
            "legacy",
            Some(9),
            "unused hint",
            true,
            true,
            "binding enabled on adapter",
        ),
        (
            "ambiguous",
            None,
            "Fixture NIC",
            true,
            false,
            "More than one adapter matches",
        ),
        (
            "provider_failed",
            None,
            "Ethernet [1]*",
            true,
            false,
            "fixture query failed",
        ),
        (
            "readonly_enabled",
            None,
            "Ethernet [1]*",
            false,
            true,
            "binding already enabled",
        ),
        (
            "readonly_disabled",
            None,
            "Ethernet [1]*",
            false,
            false,
            "winpkfilter_binding_disabled",
        ),
    ] {
        let binding_script =
            ParallelInterceptor::build_winpkfilter_binding_script(index, Some(hint), repair)
                .unwrap();
        let fixture = format!(
            r#"
                $PSModuleAutoLoadingPreference='None'
                Import-Module ($PSHOME + '\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -ErrorAction Stop
                $script:mode='{mode}'
                $script:legacyCalls=0
                $script:owned=[pscustomobject]@{{Name='Ethernet [1]*';InterfaceDescription='Fixture NIC';ComponentID='nt_ndisrd';Enabled=($script:mode -eq 'readonly_enabled')}}
                $script:other=[pscustomobject]@{{Name='Ethernet 1-other';InterfaceDescription='Fixture NIC';ComponentID='nt_ndisrd';Enabled=$false}}
                function Get-NetAdapter {{
                    [CmdletBinding()] param([int]$InterfaceIndex)
                    if ($InterfaceIndex -ne 9) {{ throw 'fixture wrong interface index' }}
                    [pscustomobject]@{{Name=$(if ($script:mode -eq 'legacy') {{ 'unresolved adapter alias' }} else {{ $script:owned.Name }})}}
                }}
                function Get-CimInstance {{
                    [CmdletBinding()] param([string]$ClassName, [string]$Filter)
                    $script:legacyCalls++
                    [pscustomobject]@{{Name='Fixture NIC';NetConnectionID=$script:owned.Name;InterfaceIndex=9}}
                }}
                function Get-WmiObject {{ throw 'fixture must not query the real WMI provider' }}
                function Get-NetAdapterBinding {{
                    [CmdletBinding()] param([switch]$AllBindings)
                    if (-not $AllBindings) {{ throw 'fixture expected unfiltered binding query' }}
                    if ($script:mode -eq 'provider_failed') {{ Write-Error 'fixture query failed'; return }}
                    if ($script:other.Enabled) {{ throw 'fixture changed an unrelated adapter' }}
                    $script:owned; $script:other
                }}
                function Enable-NetAdapterBinding {{
                    [CmdletBinding()] param([object[]]$InputObject, [bool]$Confirm)
                    if ($script:mode.StartsWith('readonly')) {{ throw 'fixture read-only mutation' }}
                    if ($InputObject.Count -ne 1 -or -not [object]::ReferenceEquals($InputObject[0], $script:owned)) {{ throw 'fixture wrong binding instance' }}
                    $script:owned.Enabled=$true
                }}
                function Get-Service {{
                    [CmdletBinding()] param([string]$Name)
                    if ($script:mode.StartsWith('readonly')) {{ throw 'fixture read-only service access' }}
                    [pscustomobject]@{{Status='Running'}}
                }}
                function Start-Service {{ throw 'fixture must not start any real service' }}
                function Start-Sleep {{ param([int]$Milliseconds,[int]$Seconds) }}
                {binding_script}
                if ($script:mode -eq 'legacy') {{
                    if ($script:legacyCalls -ne 1) {{ throw 'fixture legacy fallback was not used once' }}
                }} elseif ($script:legacyCalls -ne 0) {{
                    throw 'fixture unnecessary legacy WMI lookup'
                }}
            "#
        );
        let output = ParallelInterceptor::run_powershell_with_timeout_capture(&fixture, 8);
        assert_eq!(
            output.success, success,
            "{mode} / {index:?}: {} / {}",
            output.stdout, output.stderr
        );
        assert!(
            format!("{}{}", output.stdout, output.stderr).contains(marker),
            "{mode}: {} / {}",
            output.stdout,
            output.stderr
        );
    }
}

#[test]
fn test_build_ensure_winpkfilter_binding_script_uses_interface_index_when_available() {
    let script =
        ParallelInterceptor::build_ensure_winpkfilter_binding_script(Some(54), Some("Wi-Fi"))
            .unwrap();

    assert!(script.contains("$adapterIfIndex = 54"));
    assert!(script.contains(
            "Get-CimInstance -ClassName Win32_NetworkAdapter -Filter ('InterfaceIndex = ' + $adapterIfIndex)"
        ));
    assert!(
        script.contains(
            "Add-BindingCandidate $candidates 'InterfaceIndex' ([string]$adapterIfIndex)"
        )
    );
    assert!(script.contains("Get-NetAdapter -InterfaceIndex ([int]$value)"));
    let interface_index_pos = script
        .find("Add-BindingCandidate $candidates 'InterfaceIndex'")
        .expect("interface-index candidate should be present");
    let name_pos = script
        .find("Add-BindingCandidate $candidates 'Name' $adapterHint")
        .expect("name candidate should be present");
    assert!(interface_index_pos < name_pos);
}

#[test]
fn test_build_check_winpkfilter_binding_script_does_not_enable_binding() {
    let script =
        ParallelInterceptor::build_check_winpkfilter_binding_script(Some(54), Some("Wi-Fi"))
            .unwrap();

    assert!(script.contains("$repairBinding = $false"));
    assert!(script.contains("winpkfilter_binding_disabled"));
    assert!(script.contains("Enable-NetAdapterBinding -InputObject $binding"));
    assert!(
        script.contains("if (-not $repairBinding)"),
        "read-only checks must branch before enabling nt_ndisrd"
    );
}

#[test]
fn disabled_route_binding_preflight_never_requests_missing_binding_repair() {
    // Read-only startup sees an unbound Ethernet owner while virtual
    // adapters can remain in NDISRD's list. The public preflight response,
    // not the private validation field, controls startup repair.
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    let error = interceptor.record_unavailable_route_binding("Ethernet", true);
    let response = binding_preflight_result(&mut interceptor, &Err(error));
    assert_eq!(response.status, "unrecoverable");
    assert_eq!(
        response.binding_stage.as_deref(),
        Some("winpkfilter_binding_disabled")
    );
    assert!(response.reason.contains("Connect will enable"));
    assert!(!response.reason.contains("winpkfilter_binding_missing"));
    let error = interceptor
        .record_unavailable_route_binding("Ethernet", true)
        .to_string();
    assert!(ParallelInterceptor::is_winpkfilter_binding_disabled_failure(&error));
    assert!(!ParallelInterceptor::is_winpkfilter_binding_missing_failure(&error));
}

#[test]
fn missing_route_binding_preflight_still_requests_repair() {
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    let error = interceptor.record_unavailable_route_binding("Ethernet", false);
    assert!(ParallelInterceptor::is_winpkfilter_binding_missing_failure(
        &error.to_string()
    ));
    let response = binding_preflight_result(&mut interceptor, &Err(error));
    assert_eq!(response.status, "unrecoverable");
    assert_eq!(
        response.binding_stage.as_deref(),
        Some("winpkfilter_binding_missing")
    );
    assert!(response.reason.contains("repair"));
}

#[test]
fn test_winpkfilter_missing_binding_failure_is_structured() {
    assert!(ParallelInterceptor::is_winpkfilter_binding_missing_failure(
        "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter 'Ethernet'"
    ));
    assert!(ParallelInterceptor::is_winpkfilter_binding_missing_failure(
        "WinpkFilter binding nt_ndisrd is not installed on adapter: Ethernet"
    ));
    assert_eq!(
        ParallelInterceptor::winpkfilter_binding_missing_message("Ethernet"),
        "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter 'Ethernet'. SwiftTunnel will repair the binding automatically, then try again."
    );
}

#[test]
fn test_winpkfilter_disabled_binding_failure_is_structured() {
    assert!(
        ParallelInterceptor::is_winpkfilter_binding_disabled_failure(
            "winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter 'Wi-Fi'"
        )
    );
    assert!(
        ParallelInterceptor::is_winpkfilter_binding_disabled_failure(
            "WinpkFilter binding nt_ndisrd is disabled on adapter: Wi-Fi"
        )
    );
    assert_eq!(
        ParallelInterceptor::winpkfilter_binding_disabled_message("Wi-Fi"),
        "winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter 'Wi-Fi'. SwiftTunnel will enable it when connecting."
    );
}

#[test]
fn test_soft_accepts_missing_binding_only_after_ndisrd_adapter_selection() {
    let missing = "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter 'Wi-Fi'";
    let disabled = "winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter 'Wi-Fi'";
    let unrelated = "PowerShell exited with code 1 without emitting an error message.";

    assert!(ParallelInterceptor::should_soft_accept_binding_validation_failure(missing, true));
    assert!(!ParallelInterceptor::should_soft_accept_binding_validation_failure(missing, false));
    assert!(!ParallelInterceptor::should_soft_accept_binding_validation_failure(disabled, true));
    assert!(!ParallelInterceptor::should_soft_accept_binding_validation_failure(unrelated, true));
}

#[test]
fn test_bridge_sibling_fallback_allows_binding_fault_on_bridge_owner() {
    assert!(ParallelInterceptor::should_try_bridge_sibling_after_binding_check(true, None));

    let missing = VpnError::SplitTunnel(
        "winpkfilter_binding_missing: nt_ndisrd is not bound to adapter 'Network Bridge'"
            .to_string(),
    );
    assert!(
        ParallelInterceptor::should_try_bridge_sibling_after_binding_check(true, Some(&missing))
    );

    let disabled = VpnError::SplitTunnel(
        "winpkfilter_binding_disabled: nt_ndisrd is disabled on adapter 'Network Bridge'"
            .to_string(),
    );
    assert!(
        ParallelInterceptor::should_try_bridge_sibling_after_binding_check(true, Some(&disabled))
    );

    let unrelated = VpnError::SplitTunnel("Failed to enumerate adapters".to_string());
    assert!(
        !ParallelInterceptor::should_try_bridge_sibling_after_binding_check(true, Some(&unrelated))
    );
    assert!(
        !ParallelInterceptor::should_try_bridge_sibling_after_binding_check(false, Some(&missing))
    );
}

#[test]
fn test_winpkfilter_invalid_class_failure_is_nonfatal() {
    assert!(
        ParallelInterceptor::is_nonfatal_winpkfilter_validation_failure(
            "Get-NetAdapter : Invalid class HRESULT 0x80041010"
        )
    );
    assert!(
        ParallelInterceptor::is_nonfatal_winpkfilter_validation_failure(
            "Get-NetAdapterBinding : The term 'Get-NetAdapterBinding' is not recognized"
        )
    );
    assert!(
        !ParallelInterceptor::is_nonfatal_winpkfilter_validation_failure(
            "WinpkFilter binding nt_ndisrd is still disabled on adapter: Ethernet"
        )
    );
}

#[test]
fn test_parse_interface_guid_from_internal_name_handles_device_prefix_and_braces() {
    let expected = windows::core::GUID::try_from("12345678-1234-1234-1234-1234567890ab").unwrap();
    let parsed = ParallelInterceptor::parse_interface_guid_from_internal_name(
        "\\DEVICE\\{12345678-1234-1234-1234-1234567890AB}",
    )
    .unwrap();
    assert_eq!(parsed, expected);
}

#[test]
fn test_parse_interface_guid_from_internal_name_handles_npf_prefixed_guid() {
    let expected = windows::core::GUID::try_from("12345678-1234-1234-1234-1234567890ab").unwrap();
    let parsed = ParallelInterceptor::parse_interface_guid_from_internal_name(
        "\\Device\\NPF_{12345678-1234-1234-1234-1234567890ab}",
    )
    .unwrap();
    assert_eq!(parsed, expected);
}

#[test]
fn test_get_diagnostics_has_default_route_requires_ifindex_match() {
    let mut interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.physical_adapter_friendly_name = Some("Wi-Fi".to_string());

    interceptor.physical_adapter_if_index = Some(11);
    interceptor.default_route_if_index = Some(11);
    assert!(interceptor.get_diagnostics().has_default_route);

    interceptor.physical_adapter_if_index = Some(20);
    assert!(!interceptor.get_diagnostics().has_default_route);

    interceptor.physical_adapter_if_index = None;
    assert!(!interceptor.get_diagnostics().has_default_route);
}

#[test]
fn test_api_tunneling_enabled_defaults_to_false() {
    let interceptor = ParallelInterceptor::new(Vec::new());
    assert!(!interceptor.api_tunneling_enabled.load(Ordering::Relaxed));
}

#[test]
fn test_api_tunneling_enabled_setter() {
    let interceptor = ParallelInterceptor::new(Vec::new());
    interceptor.set_api_tunneling_enabled(true);
    assert!(interceptor.api_tunneling_enabled.load(Ordering::Relaxed));
    interceptor.set_api_tunneling_enabled(false);
    assert!(!interceptor.api_tunneling_enabled.load(Ordering::Relaxed));
}

#[test]
fn test_no_inbound_warning_waits_for_outbound_grace_period() {
    assert!(!should_log_no_inbound_warning(0, None, false));
    assert!(!should_log_no_inbound_warning(
        0,
        Some(V3_NO_INBOUND_WARNING_SECS - 1),
        false
    ));
    assert!(should_log_no_inbound_warning(
        0,
        Some(V3_NO_INBOUND_WARNING_SECS),
        false
    ));
    assert!(!should_log_no_inbound_warning(
        1,
        Some(V3_NO_INBOUND_WARNING_SECS),
        false
    ));
    assert!(!should_log_no_inbound_warning(
        0,
        Some(V3_NO_INBOUND_WARNING_SECS),
        true
    ));
}

#[test]
fn test_tcp_tunneled_with_api_tunneling_enabled() {
    // TCP from a Roblox process is handshake-gated when api_tunneling is
    // enabled. Existing connections whose SYN SwiftTunnel missed must not
    // be pulled into the relay midstream, and Route Assist should only
    // relay pinned join/control-plane destinations.
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 50000;
    let dst_port = 443;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::tcp(src_ip, src_port, dst_ip, dst_port), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(6, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    // Without api_tunneling: TCP should NOT be tunneled
    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));

    // With api_tunneling: established TCP without a captured SYN should
    // still bypass.
    inline_cache.clear();
    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());

    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    assert!(!should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);
    assert!(should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_route_assist_keeps_unpinned_roblox_tcp_direct_for_known_process() {
    // Regression guard for missing Roblox menus/chat/player icons and slow
    // textures: Route Assist must not relay arbitrary Roblox-owned TCP
    // just because the process is Roblox. Only pinned join/API destinations
    // ride the relay; unpinned CDN/UI TCP stays direct.
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let unpinned_cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 50010;
    let dst_port = 443;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(
        ConnectionKey::tcp(src_ip, src_port, unpinned_cdn_ip, dst_port),
        pid,
    );

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let syn_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, unpinned_cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_base_tunnel_keeps_roblox_asset_tcp_direct_even_with_stale_bootstrap_pin() {
    // Base tunnel (no Route Assist / no Bypass) is UDP gameplay only. A
    // stale bootstrap IP from a prior Route Assist/Bypass session must not
    // make Roblox asset HTTPS ride the relay, or textures and clothing load
    // slowly for users who only clicked Connect.
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(false);

    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let asset_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 50011;
    let dst_port = 443;
    let pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([asset_ip]);

    let mut connections = HashMap::new();
    connections.insert(
        ConnectionKey::tcp(src_ip, src_port, asset_ip, dst_port),
        pid,
    );

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, asset_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));
    assert!(inline_cache.is_empty());

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_dns_bypasses_for_tunnel_process_with_api_tunneling_enabled() {
    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dns_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50000;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);
    connections.insert(ConnectionKey::tcp(src_ip, src_port + 1, dns_ip, 53), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();
    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let udp_dns = build_ipv4_frame(17, src_ip, dns_ip, src_port, DNS_PORT);
    let tcp_dns = build_ipv4_frame(6, src_ip, dns_ip, src_port + 1, DNS_PORT);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &udp_dns,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    inline_cache.clear();
    assert!(!should_route_to_vpn_with_inline_cache(
        &tcp_dns,
        &snapshot,
        &mut inline_cache,
        true,
    ));
}

#[test]
fn test_tcp_api_tunneling_does_not_speculate_without_process_match() {
    // TCP API tunneling must stay process-scoped. Roblox destination IPs
    // alone are not enough to route arbitrary TCP through the relay when
    // no tunnel process is currently known.
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40001;
    let dst_port = 443;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(6, src_ip, dst_ip, src_port, dst_port);
    let mut inline_cache: InlineCache = HashMap::new();

    // Without api_tunneling: TCP should NOT be tunneled
    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        false,
    ));

    // With api_tunneling: TCP still should NOT be tunneled without a Roblox process match
    inline_cache.clear();
    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(!inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));
}

#[test]
fn test_tcp_api_tunneling_speculates_when_tunnel_process_is_active() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    // First SYNs for Roblox API/teleport TCP flows can arrive before the
    // Windows owner table publishes their source port. If a tunnel process
    // is already active, allow destination-guarded TCP speculation.
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40001;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |ip, port| {
            if ip == src_ip && port == src_port {
                Some(tunnel_pid)
            } else {
                None
            }
        },
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_snapshot_syn_skips_owner_lookup() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40001;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);

    let mut connections = HashMap::new();
    connections.insert(
        ConnectionKey::tcp(src_ip, src_port, dst_ip, dst_port),
        tunnel_pid,
    );
    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |_ip, _port| panic!("snapshot-owned SYN should not call tcp_owner_lookup"),
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, dst_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_bootstrap_asset_syn_for_unrelated_owner() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40005;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let unrelated_pid = 5678;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |ip, port| {
            if ip == src_ip && port == src_port {
                Some(unrelated_pid)
            } else {
                None
            }
        },
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_route_assist_skips_owner_lookup_for_unrelated_https_syn() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let web_ip = Ipv4Addr::new(142, 250, 80, 46);
    let src_port = 40003;
    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["robloxplayerbeta.exe".to_string()].into_iter().collect(),
        tunnel_pids: [1234].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };
    let frame = build_ipv4_tcp_frame_with_flags(src_ip, web_ip, src_port, 443, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();
    let lookups = std::cell::Cell::new(0u32);

    assert!(!should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |_, _| {
            lookups.set(lookups.get() + 1);
            Some(1234)
        },
    ));
    assert_eq!(
        lookups.get(),
        0,
        "an unrelated HTTPS SYN must not read the TCP owner table on the reader"
    );
}

#[test]
fn test_route_assist_keeps_unpinned_asset_syn_direct() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40002;
    let dst_port = 80;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |ip, port| {
            if ip == src_ip && port == src_port {
                Some(tunnel_pid)
            } else {
                None
            }
        },
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_full_country_ban_relays_unpinned_asset_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40002;
    let dst_port = 80;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |ip, port| {
            if ip == src_ip && port == src_port {
                Some(tunnel_pid)
            } else {
                None
            }
        },
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, cdn_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_with_confirmed_dpi_keeps_asset_tcp_direct() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);
    // GoodbyeDPI reported a working mode, so the block is already being
    // evaded and the relay adds nothing but latency on this path.
    crate::roblox_proxy::hosts::set_dpi_evasion_confirmed(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40003;
    let dst_port = 80;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(tunnel_pid)
                } else {
                    None
                }
            },
        ),
        "asset TCP must go direct once DPI evasion is confirmed; relaying a game's whole asset set is what made pages take minutes to load"
    );

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_with_confirmed_dpi_still_relays_gameplay_udp() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);
    crate::roblox_proxy::hosts::set_dpi_evasion_confirmed(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let game_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 50100;
    let tunnel_pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(
        ConnectionKey::new(src_ip, src_port, Protocol::Udp),
        tunnel_pid,
    );

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, game_ip, src_port, 49152);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_routing_flags(&frame, &snapshot, &mut inline_cache, true, true,),
        "gameplay UDP must keep relaying whatever DPI evasion reports; that is the point of the tunnel"
    );

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_relays_browser_owned_roblox_http_without_bootstrap_pin() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_web_ip = Ipv4Addr::new(128, 116, 50, 3);
    let src_port = 40110;
    let dst_port = 443;
    let browser_pid = 9002;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["robloxplayerbeta.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_web_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        ),
        "Full Country Ban must relay Roblox website traffic even before hosts pins are published"
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        roblox_web_ip,
        dst_port
    )));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_relays_owner_missing_roblox_http_without_bootstrap_pin() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_web_ip = Ipv4Addr::new(128, 116, 50, 4);
    let src_port = 40111;
    let dst_port = 443;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["robloxplayerbeta.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_web_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |_ip, _port| None,
            |_pid| None,
        ),
        "Full Country Ban must handle first browser SYNs before Windows publishes the owner"
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        roblox_web_ip,
        dst_port
    )));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_relays_owner_missing_https_when_pin_missing() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40116;
    let dst_port = 443;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["robloxplayerbeta.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |_ip, _port| None,
            |_pid| None,
        ),
        "Full Country Ban must relay first HTTPS SYNs when Windows has not published the owner yet"
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, cdn_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_keeps_known_unrelated_browser_https_direct() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let unrelated_ip = Ipv4Addr::new(93, 184, 216, 34);
    let src_port = 40117;
    let dst_port = 443;
    let browser_pid = 9008;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["robloxplayerbeta.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, unrelated_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        ),
        "Full Country Ban should not relay clearly unrelated browser HTTPS once owner lookup succeeds"
    );
    assert!(inline_cache.is_empty());

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_route_assist_keeps_browser_owned_unpinned_roblox_http_direct() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(false);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_web_ip = Ipv4Addr::new(128, 116, 50, 5);
    let src_port = 40112;
    let dst_port = 443;
    let browser_pid = 9003;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["robloxplayerbeta.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_web_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        ),
        "Route Assist should not restore broad browser Roblox-range tunneling"
    );
    assert!(inline_cache.is_empty());

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_bootstraps_active_asset_syn_when_owner_not_published_yet() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(23, 61, 202, 142);
    let src_port = 40006;
    let dst_port = 80;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([cdn_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |_ip, _port| None,
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, cdn_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_bootstrap_unknown_owner_non_roblox_http_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let unrelated_ip = Ipv4Addr::new(93, 184, 216, 34);
    let src_port = 40020;
    let dst_port = 443;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, unrelated_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |_ip, _port| None,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_bootstraps_active_asset_syn_when_app_scope_exists_without_pid() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(23, 61, 202, 142);
    let src_port = 40007;
    let dst_port = 80;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([cdn_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["ip_checker.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache_and_tcp_owner_lookup(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
        |_ip, _port| None,
    ));
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, cdn_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_bootstraps_asset_syn_when_owner_pid_name_matches_app_scope() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(23, 61, 202, 142);
    let src_port = 40008;
    let dst_port = 80;
    let tunnel_pid = 8580;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([cdn_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["ip_checker.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(tunnel_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == tunnel_pid {
                    Some("ip_checker.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(src_ip, src_port, cdn_ip, dst_port)));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_bootstrap_asset_syn_when_owner_pid_name_is_unrelated() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(23, 61, 202, 142);
    let src_port = 40009;
    let dst_port = 80;
    let unrelated_pid = 9001;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: ["ip_checker.exe".to_string()].into_iter().collect(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(unrelated_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == unrelated_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.is_empty());
}

#[test]
fn test_browser_http_scope_matches_exact_browser_stems() {
    assert!(process_name_in_browser_http_scope(
        "C:\\Program Files\\Google\\Chrome\\Application\\Chrome.exe"
    ));
    assert!(process_name_in_browser_http_scope(
        "C:\\Browsers\\chromium.exe"
    ));
    assert!(process_name_in_browser_http_scope("opera.exe"));
    assert!(!process_name_in_browser_http_scope("chrome_helper.exe"));
    assert!(!process_name_in_browser_http_scope("Discord.exe"));
}

#[test]
fn test_tcp_api_tunneling_allows_browser_owned_roblox_http_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_api_ip = Ipv4Addr::new(128, 116, 50, 3);
    let src_port = 40010;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let browser_pid = 9002;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([roblox_api_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        roblox_api_ip,
        dst_port
    )));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_allow_browser_owned_non_roblox_http_syn() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let unrelated_ip = Ipv4Addr::new(93, 184, 216, 34);
    let src_port = 40011;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let browser_pid = 9002;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, unrelated_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_allows_tunnel_owned_http_syn_for_mss_clamp() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_api_ip = Ipv4Addr::new(128, 116, 50, 3);
    let src_port = 40018;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([roblox_api_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(tunnel_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == tunnel_pid {
                    Some("RobloxPlayerBeta.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        roblox_api_ip,
        dst_port
    )));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn completed_tcp_captures_are_retired_only_by_a_newer_complete_owner_table() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(128, 116, 50, 3);
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst]);
    let now = Instant::now();
    let captured_at = now - Duration::from_secs(2);
    let mut cache: InlineCache = (1..=MAX_INLINE_CACHE_ENTRIES)
        .map(|port| {
            (
                InlineCacheKey::Tcp(src, port as u16, dst, 443),
                InlineCacheEntry::Tcp {
                    initial_sequence: 1,
                    captured_at,
                },
            )
        })
        .collect();
    let mut snapshot =
        ProcessSnapshot::empty(["robloxplayerbeta.exe".to_string()].into_iter().collect());
    // An empty synthetic snapshot, metadata-only update or failed native
    // refresh supplies no proof that the captured socket has ended.
    prune_inline_cache_on_snapshot_refresh(&mut cache, &snapshot);
    assert_eq!(cache.len(), MAX_INLINE_CACHE_ENTRIES);
    snapshot.owner_table_started_at = Some(captured_at - Duration::from_millis(1));
    prune_inline_cache_on_snapshot_refresh(&mut cache, &snapshot);
    assert_eq!(
        cache.len(),
        MAX_INLINE_CACHE_ENTRIES,
        "a late-published pre-SYN query cannot retire a new capture"
    );
    snapshot.owner_table_started_at = Some(now);
    // Windows may report PID zero during TCP teardown. Presence of the
    // socket, rather than its owner or tunnel policy, preserves its route.
    snapshot
        .connections
        .insert(ConnectionKey::tcp(src, 5000, dst, 443), 0);
    prune_inline_cache_on_snapshot_refresh(&mut cache, &snapshot);
    assert_eq!(cache.len(), 1);
    let ack = build_ipv4_tcp_frame_with_flags(src, dst, 5000, 443, 0x10);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &ack,
            &snapshot,
            &mut cache,
            false,
            |_, _| None,
            |_| None
        )
    );
    // Retiring closed sockets frees admission for the next real SYN,
    // without evicting that still-present half-closed connection.
    let syn = build_ipv4_tcp_frame_with_flags(src, dst, 40019, 443, 0x02);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn,
            &snapshot,
            &mut cache,
            true,
            |_, _| Some(1234),
            |_| Some("RobloxPlayerBeta.exe".into())
        )
    );
    prune_inline_cache_on_snapshot_refresh(&mut cache, &snapshot);
    assert_eq!(
        cache.len(),
        2,
        "the query started before the new SYN and cannot expire it"
    );
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn full_inline_cache_does_not_relay_only_a_new_tcp_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(128, 116, 50, 3);
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst]);
    let snapshot =
        ProcessSnapshot::empty(["robloxplayerbeta.exe".to_string()].into_iter().collect());
    let mut cache: InlineCache = (1..=MAX_INLINE_CACHE_ENTRIES)
        .map(|port| {
            (
                InlineCacheKey::Tcp(src, port as u16, dst, 443),
                InlineCacheEntry::tcp(1),
            )
        })
        .collect();
    let syn = build_ipv4_tcp_frame_with_flags(src, dst, 40019, 443, 0x02);
    let ack = build_ipv4_tcp_frame_with_flags(src, dst, 40019, 443, 0x10);
    for frame in [&syn, &ack] {
        assert!(
            !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
                frame,
                &snapshot,
                &mut cache,
                true,
                |_, _| Some(1234),
                |_| Some("RobloxPlayerBeta.exe".to_string()),
            )
        );
    }
    assert_eq!(cache.len(), MAX_INLINE_CACHE_ENTRIES);
    // An existing half-closed flow retains ownership; a snapshot refresh
    // cannot expire it just because its local FIN was sent a minute ago.
    prune_inline_cache_on_snapshot_refresh(&mut cache, &ProcessSnapshot::empty(Default::default()));
    let live_ack = build_ipv4_tcp_frame_with_flags(src, dst, 5000, 443, 0x10);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &live_ack,
            &snapshot,
            &mut cache,
            true,
            |_, _| None,
            |_| None,
        )
    );
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}
#[test]
fn test_tcp_api_tunneling_captured_roblox_syn_allows_follow_on_packet() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_api_ip = Ipv4Addr::new(128, 116, 50, 3);
    let src_port = 40019;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([roblox_api_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let syn_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x02);
    let follow_on_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x18);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn_frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(tunnel_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == tunnel_pid {
                    Some("RobloxPlayerBeta.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        roblox_api_ip,
        dst_port
    )));
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &follow_on_frame,
            &snapshot,
            &mut inline_cache,
            true,
            |_ip, _port| None,
            |_pid| None,
        )
    );

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_allows_browser_owned_active_bootstrap_http_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let bootstrap_cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40015;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let browser_pid = 9005;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([bootstrap_cdn_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, bootstrap_cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        bootstrap_cdn_ip,
        dst_port
    )));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_keeps_direct_only_bootstrap_roblox_range_direct() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let critical_settings_ip = Ipv4Addr::new(128, 116, 46, 3);
    let src_port = 40018;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([critical_settings_ip]);
    crate::roblox_proxy::hosts::set_direct_only_bootstrap_ips_for_test([critical_settings_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame =
        build_ipv4_tcp_frame_with_flags(src_ip, critical_settings_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(tunnel_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == tunnel_pid {
                    Some("RobloxPlayerBeta.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.is_empty());

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_keeps_unpinned_settings_ip_direct_without_sni_learning() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    // Unpinned settings-CDN edge: connect-time DNS repair missed it. Under
    // Partial/Route Assist it must stay direct instead of getting relayed
    // first and maybe breaking the current session.
    let unpinned_settings_ip = Ipv4Addr::new(65, 9, 168, 100);
    let src_port = 40021;
    let dst_port = 443;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };
    let owner_lookup = |ip: Ipv4Addr, port: u16| {
        if ip == src_ip && port == src_port {
            Some(tunnel_pid)
        } else {
            None
        }
    };
    let process_lookup = |pid: u32| {
        if pid == tunnel_pid {
            Some("RobloxPlayerBeta.exe".to_string())
        } else {
            None
        }
    };

    let mut inline_cache: InlineCache = HashMap::new();

    let syn_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, unpinned_settings_ip, src_port, dst_port, 0x02);
    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );
    assert!(inline_cache.is_empty());
    assert!(!crate::roblox_proxy::hosts::is_direct_only_bootstrap_ip(
        unpinned_settings_ip
    ));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_full_country_ban_relays_even_direct_only_tcp_for_known_process() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let direct_only_ip = Ipv4Addr::new(65, 9, 168, 101);
    let src_port = 40022;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_direct_only_bootstrap_ips_for_test([direct_only_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, direct_only_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(tunnel_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == tunnel_pid {
                    Some("RobloxPlayerBeta.exe".to_string())
                } else {
                    None
                }
            },
        ),
        "Full Country Ban must relay Roblox TCP even when the IP was direct-only in Route Assist"
    );
    assert!(inline_cache.contains_key(&InlineCacheKey::Tcp(
        src_ip,
        src_port,
        direct_only_ip,
        dst_port
    )));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn tcp_relay_capture_does_not_move_another_connection_with_the_same_local_port() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(65, 9, 168, 101);
    let other_dst = Ipv4Addr::new(65, 9, 168, 102);
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst, other_dst]);
    let mut snapshot = ProcessSnapshot::empty(HashSet::new());
    snapshot.tunnel_pids.insert(1234);
    let mut cache = InlineCache::new();
    let initial = build_ipv4_tcp_frame_with_flags(src, dst, 41000, 443, 0x02);
    let ack = build_ipv4_tcp_frame_with_flags(src, dst, 41000, 443, 0x10);
    // Windows may reuse a local endpoint for a different remote endpoint.
    // This connection was already direct when capture started; its SYN
    // was never relayed, so its ACK must not borrow another flow's capture.
    let other_acks = [
        build_ipv4_tcp_frame_with_flags(src, other_dst, 41000, 443, 0x10),
        build_ipv4_tcp_frame_with_flags(src, dst, 41000, 80, 0x10),
    ];
    let mut route = |packet: &[u8]| {
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            packet,
            &snapshot,
            &mut cache,
            true,
            |_, _| Some(1234),
            |_| Some("RobloxPlayerBeta.exe".into()),
        )
    };
    assert!(route(&initial));
    let other_stayed_direct = other_acks.iter().all(|packet| !route(packet));
    let stayed_on_relay = route(&ack);
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    assert!(
        other_stayed_direct,
        "an existing direct TCP connection borrowed another destination's relay capture"
    );
    assert!(
        stayed_on_relay,
        "the captured connection lost its relay route"
    );
}

#[test]
fn closing_one_captured_tcp_peer_does_not_remove_another_peers_route() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(65, 9, 168, 101);
    let other_dst = Ipv4Addr::new(65, 9, 168, 102);
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst, other_dst]);
    let mut snapshot = ProcessSnapshot::empty(HashSet::new());
    snapshot.tunnel_pids.insert(1234);
    let mut cache = InlineCache::new();
    let mut route = |remote, flags| {
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &build_ipv4_tcp_frame_with_flags(src, remote, 41000, 443, flags),
            &snapshot,
            &mut cache,
            true,
            |_, _| Some(1234),
            |_| Some("RobloxPlayerBeta.exe".into()),
        )
    };
    let first_started = route(dst, 0x02);
    let second_started = route(other_dst, 0x02);
    let first_closed = route(dst, 0x14);
    let second_kept_route = route(other_dst, 0x10);
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
    assert!(first_started && second_started && first_closed);
    assert!(
        second_kept_route,
        "closing one TCP peer removed another peer's capture"
    );
}

#[test]
fn test_tcp_api_tunneling_does_not_learn_direct_only_from_non_direct_only_sni() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let control_ip = Ipv4Addr::new(65, 9, 168, 101);
    let src_port = 40023;
    let retry_src_port = 40024;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([control_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };
    let owner_lookup = |ip: Ipv4Addr, port: u16| {
        if ip == src_ip && (port == src_port || port == retry_src_port) {
            Some(tunnel_pid)
        } else {
            None
        }
    };
    let process_lookup = |pid: u32| {
        if pid == tunnel_pid {
            Some("RobloxPlayerBeta.exe".to_string())
        } else {
            None
        }
    };

    let mut inline_cache: InlineCache = HashMap::new();

    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, control_ip, src_port, dst_port, 0x02);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    // games.roblox.com is route-assisted on purpose; its SNI must not
    // poison the destination IP into the direct-only set.
    let client_hello =
        crate::roblox_proxy::tls_sni::build_client_hello_with_sni("games.roblox.com");
    let hello_frame =
        build_ipv4_tcp_frame_with_payload(src_ip, control_ip, src_port, dst_port, &client_hello);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &hello_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    assert!(!crate::roblox_proxy::hosts::is_direct_only_bootstrap_ip(
        control_ip
    ));
    let next_syn =
        build_ipv4_tcp_frame_with_flags(src_ip, control_ip, retry_src_port, dst_port, 0x02);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &next_syn,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_learn_direct_only_from_ethernet_trailer_bytes() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(65, 9, 168, 103);
    let src_port = 40026;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };
    let owner_lookup = |ip: Ipv4Addr, port: u16| {
        if ip == src_ip && port == src_port {
            Some(tunnel_pid)
        } else {
            None
        }
    };
    let process_lookup = |pid: u32| {
        if pid == tunnel_pid {
            Some("RobloxPlayerBeta.exe".to_string())
        } else {
            None
        }
    };

    let mut inline_cache: InlineCache = HashMap::new();

    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    // A ClientHello that sits entirely PAST the declared IPv4 total length
    // (a zero-payload ACK followed by trailer/padding bytes) must never be
    // parsed as payload, even though the bytes themselves are well-formed.
    let client_hello =
        crate::roblox_proxy::tls_sni::build_client_hello_with_sni("clientsettingscdn.roblox.com");
    let mut trailer_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x10);
    let ip_start = 14;
    trailer_frame[ip_start + 2..ip_start + 4].copy_from_slice(&40u16.to_be_bytes());
    trailer_frame.extend_from_slice(&client_hello);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &trailer_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    assert!(!crate::roblox_proxy::hosts::is_direct_only_bootstrap_ip(
        dst_ip
    ));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_learn_direct_only_from_malformed_tls_payload() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::new(65, 9, 168, 102);
    let src_port = 40025;
    let dst_port = 443;
    let tunnel_pid = 1234;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };
    let owner_lookup = |ip: Ipv4Addr, port: u16| {
        if ip == src_ip && port == src_port {
            Some(tunnel_pid)
        } else {
            None
        }
    };
    let process_lookup = |pid: u32| {
        if pid == tunnel_pid {
            Some("RobloxPlayerBeta.exe".to_string())
        } else {
            None
        }
    };

    let mut inline_cache: InlineCache = HashMap::new();

    let syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, src_port, dst_port, 0x02);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &syn_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    // A handshake-looking but truncated/garbled record must teach nothing.
    let garbage = [0x16, 0x03, 0x01, 0xFF, 0xFF, 0x01, 0xDE, 0xAD];
    let garbage_frame =
        build_ipv4_tcp_frame_with_payload(src_ip, dst_ip, src_port, dst_port, &garbage);
    assert!(
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &garbage_frame,
            &snapshot,
            &mut inline_cache,
            true,
            owner_lookup,
            process_lookup,
        )
    );

    assert!(!crate::roblox_proxy::hosts::is_direct_only_bootstrap_ip(
        dst_ip
    ));

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_allow_browser_owned_inactive_bootstrap_http_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let bootstrap_cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40016;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let browser_pid = 9006;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, bootstrap_cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(browser_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == browser_pid {
                    Some("chrome.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_does_not_allow_unrelated_owner_to_active_bootstrap_http_syn() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let bootstrap_cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40017;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let unrelated_pid = 9007;

    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([bootstrap_cdn_ip]);

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, bootstrap_cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(unrelated_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == unrelated_pid {
                    Some("Discord.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.is_empty());

    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tcp_api_tunneling_does_not_allow_unrelated_owner_to_roblox_http_syn() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_api_ip = Ipv4Addr::new(128, 116, 50, 3);
    let src_port = 40012;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let unrelated_pid = 9003;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(
        !should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            &frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(unrelated_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == unrelated_pid {
                    Some("Discord.exe".to_string())
                } else {
                    None
                }
            },
        )
    );
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_does_not_tunnel_follow_on_packet_after_rejected_syn() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_api_ip = Ipv4Addr::new(128, 116, 50, 3);
    let src_port = 40013;
    let dst_port = 443;
    let tunnel_pid = 1234;
    let unrelated_pid = 9004;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let syn_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x02);
    let follow_on_frame =
        build_ipv4_tcp_frame_with_flags(src_ip, roblox_api_ip, src_port, dst_port, 0x18);
    let mut inline_cache: InlineCache = HashMap::new();

    let mut route = |frame: &[u8]| {
        should_route_to_vpn_with_inline_cache_and_tcp_owner_process_lookup(
            frame,
            &snapshot,
            &mut inline_cache,
            true,
            |ip, port| {
                if ip == src_ip && port == src_port {
                    Some(unrelated_pid)
                } else {
                    None
                }
            },
            |pid| {
                if pid == unrelated_pid {
                    Some("Discord.exe".to_string())
                } else {
                    None
                }
            },
        )
    };

    assert!(!route(&syn_frame));
    assert!(!route(&follow_on_frame));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_does_not_bootstrap_non_syn_asset_packet() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40003;
    let dst_port = 80;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x10);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_does_not_bootstrap_non_asset_port() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let cdn_ip = Ipv4Addr::new(184, 87, 193, 160);
    let src_port = 40004;
    let dst_port = 25;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, cdn_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_api_tunneling_does_not_speculate_roblox_non_http_syn() {
    let src_ip = Ipv4Addr::new(10, 0, 0, 2);
    let roblox_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 40014;
    let dst_port = 8443;
    let tunnel_pid = 1234;

    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids: [tunnel_pid].into_iter().collect(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_tcp_frame_with_flags(src_ip, roblox_ip, src_port, dst_port, 0x02);
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());
}

#[test]
fn test_tcp_port_fallback_does_not_tunnel_established_api_tcp_without_captured_syn() {
    // TCP must not tunnel just because the owner table has a Roblox source
    // port. If SwiftTunnel missed the SYN, the connection was negotiated
    // outside the relay and may advertise an unsafe MSS for Route Assist.
    let cached_ip = Ipv4Addr::new(10, 10, 10, 10);
    let packet_ip = Ipv4Addr::new(10, 10, 10, 11);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let src_port = 53001;
    let dst_port = 443;
    let pid = 5555;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(cached_ip, src_port, Protocol::Tcp), pid);
    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: [src_port].into_iter().collect(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(6, packet_ip, dst_ip, src_port, dst_port);

    let mut cache_without_api: InlineCache = HashMap::new();
    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut cache_without_api,
        false,
    ));

    let mut cache_with_api: InlineCache = HashMap::new();
    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut cache_with_api,
        true,
    ));
    assert!(cache_with_api.is_empty());

    let exact_owner_frame = build_ipv4_frame(6, cached_ip, dst_ip, src_port, dst_port);
    let mut exact_owner_cache: InlineCache = HashMap::new();
    assert!(!should_route_to_vpn_with_inline_cache(
        &exact_owner_frame,
        &snapshot,
        &mut exact_owner_cache,
        true,
    ));
    assert!(exact_owner_cache.is_empty());
}

#[test]
fn test_api_tunneling_collects_and_publishes_roblox_tcp_ports() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let roblox_pid = 1111;
    let chrome_pid = 2222;
    let roblox_port = 53001;
    let chrome_port = 53002;
    let roblox_udp_port = 53003;
    let roblox_control_ip = Ipv4Addr::new(128, 116, 50, 100);

    let mut connections = HashMap::new();
    connections.insert(
        ConnectionKey::new(Ipv4Addr::new(10, 0, 0, 10), roblox_port, Protocol::Tcp),
        roblox_pid,
    );
    connections.insert(
        ConnectionKey::new(Ipv4Addr::new(10, 0, 0, 11), chrome_port, Protocol::Tcp),
        chrome_pid,
    );
    connections.insert(
        ConnectionKey::new(Ipv4Addr::new(10, 0, 0, 10), roblox_udp_port, Protocol::Udp),
        roblox_pid,
    );

    let mut pid_names = HashMap::new();
    pid_names.insert(roblox_pid, "RobloxApp.exe".to_string());
    pid_names.insert(chrome_pid, "chrome.exe".to_string());

    let tunnel_apps: HashSet<String> = ["robloxplayerbeta.exe".to_string()].into_iter().collect();
    let mut ports =
        collect_tunnel_tcp_ports_for_api_tunneling(&connections, &pid_names, &tunnel_apps);
    ports.sort_unstable();
    assert_eq!(ports, vec![roblox_port]);

    let cache = LockFreeProcessCache::new(vec!["robloxplayerbeta.exe".to_string()]);
    cache.update_with_tcp_ports(connections, pid_names, &ports);

    let snapshot = cache.get_snapshot();
    let frame = build_ipv4_frame(
        6,
        Ipv4Addr::new(10, 0, 0, 99),
        roblox_control_ip,
        roblox_port,
        443,
    );
    let mut inline_cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    assert!(inline_cache.is_empty());

    let syn_frame = build_ipv4_tcp_frame_with_flags(
        Ipv4Addr::new(10, 0, 0, 99),
        roblox_control_ip,
        roblox_port,
        443,
        0x02,
    );
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([roblox_control_ip]);
    assert!(should_route_to_vpn_with_inline_cache(
        &syn_frame,
        &snapshot,
        &mut inline_cache,
        true,
    ));
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

#[test]
fn test_tunnel_scope_rejects_legacy_store_host_exact_match() {
    let tunnel_apps: HashSet<String> = ["windows10universal.exe".to_string()].into_iter().collect();
    let snapshot = ProcessSnapshot {
        connections: HashMap::new(),
        pid_names: HashMap::new(),
        tunnel_apps: tunnel_apps.clone(),
        tunnel_pids: HashSet::new(),
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    assert!(!process_name_in_tunnel_scope(
        "Windows10Universal.exe",
        &snapshot
    ));

    let pid = 3333;
    let port = 53004;
    let mut connections = HashMap::new();
    connections.insert(
        ConnectionKey::new(Ipv4Addr::new(10, 0, 0, 12), port, Protocol::Tcp),
        pid,
    );
    let mut pid_names = HashMap::new();
    pid_names.insert(pid, "Windows10Universal.exe".to_string());

    assert!(
        collect_tunnel_tcp_ports_for_api_tunneling(&connections, &pid_names, &tunnel_apps)
            .is_empty()
    );
}

#[test]
fn test_udp_unaffected_by_api_tunneling_flag() {
    // UDP routing should be identical regardless of api_tunneling flag
    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50000;
    let dst_port = 55000;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();

    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);

    let mut cache_a: InlineCache = HashMap::new();
    let result_a = should_route_to_vpn_with_inline_cache(&frame, &snapshot, &mut cache_a, false);

    let mut cache_b: InlineCache = HashMap::new();
    let result_b = should_route_to_vpn_with_inline_cache(&frame, &snapshot, &mut cache_b, true);

    assert_eq!(
        result_a, result_b,
        "UDP routing must be identical regardless of api_tunneling"
    );
    assert!(
        result_a,
        "gameplay-shaped UDP from tunnel app should tunnel"
    );
}

#[test]
fn test_normal_tunnel_keeps_non_game_udp_443_direct() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(false);
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50000;
    let dst_port = 443;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();
    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut cache: InlineCache = HashMap::new();

    assert!(!should_route_to_vpn_with_inline_cache(
        &frame, &snapshot, &mut cache, false,
    ));
    assert!(
        cache.is_empty(),
        "direct UDP/443 must not poison the inline cache"
    );
}

#[test]
fn test_full_country_ban_relays_non_game_udp_443() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(true);

    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
    let src_port = 50000;
    let dst_port = 443;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, src_port, Protocol::Udp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();
    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let frame = build_ipv4_frame(17, src_ip, dst_ip, src_port, dst_port);
    let mut cache: InlineCache = HashMap::new();

    assert!(should_route_to_vpn_with_inline_cache(
        &frame, &snapshot, &mut cache, false,
    ));

    crate::roblox_proxy::hosts::set_country_ban_bypass_routing_for_test(false);
}

#[test]
fn test_country_bypass_can_tunnel_tcp_while_udp_stays_direct() {
    let _guard = BOOTSTRAP_ROUTE_IP_TEST_LOCK.lock().unwrap();
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();

    let src_ip = Ipv4Addr::new(192, 168, 1, 100);
    let dst_ip = Ipv4Addr::new(128, 116, 50, 100);
    let udp_src_port = 50000;
    let tcp_src_port = 50001;
    let pid = 1234;

    let mut connections = HashMap::new();
    connections.insert(ConnectionKey::new(src_ip, udp_src_port, Protocol::Udp), pid);
    connections.insert(ConnectionKey::new(src_ip, tcp_src_port, Protocol::Tcp), pid);

    let tunnel_pids: HashSet<u32> = [pid].into_iter().collect();
    let snapshot = ProcessSnapshot {
        connections,
        pid_names: HashMap::new(),
        tunnel_apps: HashSet::new(),
        tunnel_pids,
        explicit_tunnel_udp_ports: HashSet::new(),
        explicit_tunnel_tcp_ports: HashSet::new(),
        tunnel_udp_ports: HashSet::new(),
        tunnel_tcp_ports: HashSet::new(),
        version: 0,
        owner_table_started_at: None,
        created_at: std::time::Instant::now(),
    };

    let udp_frame = build_ipv4_frame(17, src_ip, dst_ip, udp_src_port, 49152);
    let mut udp_cache: InlineCache = HashMap::new();
    assert!(!should_route_to_vpn_with_routing_flags(
        &udp_frame,
        &snapshot,
        &mut udp_cache,
        true,
        false,
    ));

    let tcp_syn_frame = build_ipv4_tcp_frame_with_flags(src_ip, dst_ip, tcp_src_port, 443, 0x02);
    let mut tcp_cache: InlineCache = HashMap::new();
    crate::roblox_proxy::hosts::set_active_bootstrap_ips_for_test([dst_ip]);
    assert!(should_route_to_vpn_with_routing_flags(
        &tcp_syn_frame,
        &snapshot,
        &mut tcp_cache,
        true,
        false,
    ));
    crate::roblox_proxy::hosts::clear_active_bootstrap_ips_for_test();
}

// ------------------------------------------------------------------
// Reader rebind / recovery tests
//
// The reader's actual rebind flow requires ndisapi + a real NDIS driver,
// so we can't unit-test `run_packet_reader` itself. These tests cover
// the extracted helpers + invariants so a future regression (e.g. someone
// shortens REBIND_BACKOFFS to zero, or loses stop_flag responsiveness)
// gets caught without needing a Windows integration harness.
// ------------------------------------------------------------------

#[test]
fn test_rebind_backoffs_are_monotonically_non_decreasing() {
    // The expectation is "gentle first, patient later" — any regression
    // that shortens later backoffs vs. earlier ones would hammer the
    // driver during the exact window it needs time to resettle.
    for window in REBIND_BACKOFFS.windows(2) {
        assert!(
            window[0] <= window[1],
            "REBIND_BACKOFFS must be non-decreasing: {:?}",
            REBIND_BACKOFFS
        );
    }
}

#[test]
fn test_rebind_backoffs_length_matches_budget() {
    // The reader indexes REBIND_BACKOFFS by (rebind_attempts - 1).
    // A mismatch would panic the reader thread mid-recovery.
    assert_eq!(REBIND_BACKOFFS.len(), READER_MAX_REBINDS as usize);
}

#[test]
fn test_rebind_budget_is_at_least_one() {
    // A budget of 0 would mean "retry never" — same as old behavior,
    // defeats the point of this file's rebind machinery.
    assert!(
        READER_MAX_REBINDS >= 1,
        "Reader must allow at least one rebind attempt"
    );
}

// ------------------------------------------------------------------
#[test]
fn a_wake_over_an_empty_queue_is_not_a_dead_handle_but_a_repeating_one_is() {
    use windows::Win32::Foundation::{ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};
    let empty = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(
        ERROR_INVALID_PARAMETER.0,
    ));
    // The 3.9.8 regression: the first empty wake after a good read went
    // straight to a driver rebind.
    assert!(reader_can_ignore_empty_wake(0, &empty));
    assert!(reader_can_ignore_empty_wake(
        READER_EMPTY_WAKE_LIMIT - 1,
        &empty
    ));
    // A handle that keeps failing with no packet in between still recovers.
    assert!(!reader_can_ignore_empty_wake(
        READER_EMPTY_WAKE_LIMIT,
        &empty
    ));
    let lost = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(
        ERROR_INVALID_HANDLE.0,
    ));
    assert!(
        !reader_can_ignore_empty_wake(0, &lost),
        "a lost handle must spend the rebind budget at once"
    );
}

#[test]
fn an_empty_drain_does_not_hide_a_lost_driver_or_adapter() {
    use windows::Win32::Foundation::{
        ERROR_DEV_NOT_EXIST, ERROR_DEVICE_NOT_CONNECTED, ERROR_INVALID_HANDLE,
        ERROR_INVALID_PARAMETER, ERROR_NO_SUCH_DEVICE,
    };
    for code in [
        ERROR_INVALID_HANDLE,
        ERROR_DEV_NOT_EXIST,
        ERROR_DEVICE_NOT_CONNECTED,
        ERROR_NO_SUCH_DEVICE,
    ] {
        let error = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(code.0));
        assert!(
            !reader_can_ignore_drain_error(true, &error),
            "lost device {code:?} must consume rebind budget even after a full batch"
        );
        assert!(!reader_can_ignore_drain_error(false, &error));
    }
    let empty = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(
        ERROR_INVALID_PARAMETER.0,
    ));
    assert!(reader_can_ignore_drain_error(true, &empty));
    assert!(!reader_can_ignore_drain_error(false, &empty));
    let unspecified =
        windows::core::Error::from_hresult(windows::core::HRESULT(0x80004005u32 as i32));
    assert!(
        reader_can_ignore_drain_error(true, &unspecified),
        "legacy driver empty-queue behavior must remain supported"
    );
}

// RebindState — the pure state machine extracted from the reader loop.
// These tests cover the four branches the reader relies on:
//   1. increment on error
//   2. reset on success (with "was I recovering?" signal)
//   3. budget boundary (last-allowed attempt vs. fatal)
//   4. stop-flag shortcut (don't consume budget during shutdown)
// ------------------------------------------------------------------

const TEST_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(30),
];

#[test]
fn a_missing_adapter_exhausts_recovery_without_further_read_errors() {
    let mut state = RebindState::new(3, &TEST_BACKOFFS);
    let now = Instant::now();
    state.record_error(false);
    assert!(matches!(
        state.record_acquire_error(now, false),
        RebindDecision::Backoff(_)
    ));
    for seconds in 1..10 {
        assert!(matches!(
            state.record_acquire_error(now + Duration::from_secs(seconds), false),
            RebindDecision::Backoff(_)
        ));
    }
    assert_eq!(state.attempts(), 1);
    assert_eq!(
        state.record_acquire_error(now + READER_REACQUIRE_TIMEOUT, false),
        RebindDecision::Fatal
    );
}

#[test]
fn recovered_reads_reset_the_adapter_settling_window() {
    let mut state = RebindState::new(3, &TEST_BACKOFFS);
    let now = Instant::now();
    state.record_acquire_error(now, false);
    state.record_success();
    assert!(matches!(
        state.record_acquire_error(now + Duration::from_secs(60), false),
        RebindDecision::Backoff(_)
    ));
}

#[test]
fn disconnect_during_adapter_recovery_is_not_a_driver_failure() {
    let mut state = RebindState::new(3, &TEST_BACKOFFS);
    let now = Instant::now();
    state.record_acquire_error(now, false);
    assert_eq!(
        state.record_acquire_error(now + READER_REACQUIRE_TIMEOUT, true),
        RebindDecision::Stop
    );
}

#[test]
fn rebind_state_increments_on_error_and_returns_ordered_backoffs() {
    let mut rs = RebindState::new(3, &TEST_BACKOFFS);
    assert_eq!(rs.attempts(), 0);

    assert_eq!(
        rs.record_error(false),
        RebindDecision::Backoff(Duration::from_millis(10))
    );
    assert_eq!(rs.attempts(), 1);

    assert_eq!(
        rs.record_error(false),
        RebindDecision::Backoff(Duration::from_millis(20))
    );
    assert_eq!(rs.attempts(), 2);

    assert_eq!(
        rs.record_error(false),
        RebindDecision::Backoff(Duration::from_millis(30))
    );
    assert_eq!(rs.attempts(), 3);
}

#[test]
fn rebind_state_reset_on_success_returns_prior_count() {
    let mut rs = RebindState::new(3, &TEST_BACKOFFS);

    // Burn two attempts.
    let _ = rs.record_error(false);
    let _ = rs.record_error(false);
    assert_eq!(rs.attempts(), 2);

    // The reader uses this return value to log "recovered after N rebinds".
    assert_eq!(rs.record_success(), 2);
    assert_eq!(rs.attempts(), 0);

    // A second success with a clean counter should report 0 (idempotent,
    // no phantom "recovered after 0" log).
    assert_eq!(rs.record_success(), 0);
    assert_eq!(rs.attempts(), 0);

    // After a reset, we get the full budget back — NOT a degraded budget.
    // Regression guard: `rebind_attempts = 0` was the exact fix for C1.
    assert_eq!(
        rs.record_error(false),
        RebindDecision::Backoff(Duration::from_millis(10))
    );
}

#[test]
fn rebind_state_fatal_exactly_at_budget_boundary() {
    // Budget is 3 → 3 backoffs permitted, the 4th error is Fatal.
    // This is the invariant that decides whether we keep trying or
    // surface workers_panicked to the state machine.
    let mut rs = RebindState::new(3, &TEST_BACKOFFS);

    // 3 allowed attempts.
    assert!(matches!(rs.record_error(false), RebindDecision::Backoff(_)));
    assert!(matches!(rs.record_error(false), RebindDecision::Backoff(_)));
    assert!(matches!(rs.record_error(false), RebindDecision::Backoff(_)));
    assert_eq!(rs.attempts(), 3);

    // 4th error trips the budget — Fatal, counter still climbs so the
    // reader's fatal-path log reports the exhausted count.
    assert_eq!(rs.record_error(false), RebindDecision::Fatal);
    assert_eq!(rs.attempts(), 4);
}

#[test]
fn rebind_state_stop_flag_shortcut_does_not_consume_budget() {
    // If the user hit Disconnect mid-read, the reader should exit
    // cleanly, NOT eat a rebind attempt on its way out. Otherwise a
    // quick connect-disconnect loop could silently erode the budget.
    let mut rs = RebindState::new(3, &TEST_BACKOFFS);

    assert_eq!(rs.record_error(true), RebindDecision::Stop);
    assert_eq!(rs.attempts(), 0, "Stop must not consume rebind budget");

    // Should still have the full budget afterward.
    assert!(matches!(rs.record_error(false), RebindDecision::Backoff(_)));
    assert_eq!(rs.attempts(), 1);
}

#[test]
fn rebind_state_saturates_and_stays_fatal_past_budget() {
    // Pathological case: something higher up ignored the Fatal verdict
    // and kept feeding errors. We should keep saying Fatal and not
    // panic on backoff-array indexing.
    let mut rs = RebindState::new(3, &TEST_BACKOFFS);

    for _ in 0..10 {
        let _ = rs.record_error(false);
    }
    assert_eq!(rs.record_error(false), RebindDecision::Fatal);
    // saturating_add prevents u32 wraparound, so `attempts` keeps climbing
    // without overflow UB.
    assert!(rs.attempts() >= 4);
}

#[test]
fn test_interruptible_sleep_completes_when_stop_flag_not_set() {
    let stop = AtomicBool::new(false);
    let start = Instant::now();
    let aborted = interruptible_sleep(Duration::from_millis(120), &stop);
    let elapsed = start.elapsed();
    assert!(
        !aborted,
        "sleep should complete naturally when stop_flag is false"
    );
    assert!(
        elapsed >= Duration::from_millis(100),
        "sleep should run for at least the requested duration (got {:?})",
        elapsed
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "sleep should not massively overshoot (got {:?})",
        elapsed
    );
}

#[test]
fn test_interruptible_sleep_bails_early_when_stop_flag_set() {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    // Trigger stop_flag after ~75ms while the reader sleeps 2s (worst-case
    // rebind backoff). Expect the call to return well before the full 2s
    // timeout. Upper bound is 1500ms (not 400ms as before) because Windows
    // CI runners have 15.6ms timer resolution and no timeBeginPeriod(1);
    // `thread::sleep(50ms)` routinely overshoots to 60-100ms under load,
    // and the test should not flake on cold/loaded shared runners. Any
    // value < 2000ms still demonstrates the "bails early" property.
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(75));
        stop_clone.store(true, Ordering::Release);
    });

    let start = Instant::now();
    let aborted = interruptible_sleep(Duration::from_secs(2), &stop);
    let elapsed = start.elapsed();

    assert!(aborted, "sleep should report that it was interrupted");
    assert!(
        elapsed < Duration::from_millis(1500),
        "sleep should bail well before the 2s deadline (got {:?})",
        elapsed
    );
}

#[test]
fn test_interruptible_sleep_zero_duration_returns_stop_state() {
    // `total = 0` means the inner loop is skipped entirely and the
    // function returns whatever `stop_flag.load(...)` gives back. Exercise
    // BOTH polarities — a buggy implementation that hardcoded
    // `return true;` for the zero-duration path would pass the single-
    // polarity version of this test.
    let stop_true = AtomicBool::new(true);
    assert!(
        interruptible_sleep(Duration::from_millis(0), &stop_true),
        "total=0 with stop_flag=true should return true"
    );

    let stop_false = AtomicBool::new(false);
    assert!(
        !interruptible_sleep(Duration::from_millis(0), &stop_false),
        "total=0 with stop_flag=false should return false"
    );
}

#[test]
fn default_route_is_probed_at_most_every_two_seconds() {
    let start = Instant::now();
    assert!(route_change_check_due(None, start));
    assert!(!route_change_check_due(Some(start), start));
    assert!(!route_change_check_due(
        Some(start),
        start + Duration::from_millis(1500)
    ));
    assert!(route_change_check_due(
        Some(start),
        start + Duration::from_secs(2)
    ));
}

#[test]
fn powershell_route_fallback_runs_at_most_every_thirty_seconds() {
    let start = Instant::now();
    assert!(powershell_route_fallback_due(None, start));
    assert!(!powershell_route_fallback_due(
        Some(start),
        start + Duration::from_secs(29)
    ));
    assert!(powershell_route_fallback_due(
        Some(start),
        start + Duration::from_secs(30)
    ));
}
