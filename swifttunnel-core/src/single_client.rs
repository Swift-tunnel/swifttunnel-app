//! Desktop and Lite must not manage the machine's network state concurrently.

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, IsIconic, IsWindowVisible, MB_ICONERROR, MB_OK, MessageBoxW, SW_RESTORE,
        SW_SHOW, SetForegroundWindow, ShowWindow,
    };
    use windows::core::{PCWSTR, w};

    static PROCESS_RESERVED: AtomicBool = AtomicBool::new(false);
    static HELD_RESERVATIONS: parking_lot::Mutex<Option<Vec<Reservation>>> =
        parking_lot::Mutex::new(None);

    struct Reservation(HANDLE);
    // SAFETY: Win32 mutex HANDLEs are process-wide kernel object handles safe
    // to hold and close from any thread.
    unsafe impl Send for Reservation {}

    impl Drop for Reservation {
        fn drop(&mut self) {
            // SAFETY: this reservation owns the handle returned by CreateMutexW.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn reserve(name: PCWSTR) -> windows::core::Result<Option<Reservation>> {
        // Existence, not thread ownership, is the guard. Keep the new object's
        // handle for the process lifetime; do not wait on an existing object.
        let handle = unsafe { CreateMutexW(None, false, name)? };
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let reservation = Reservation(handle);
        Ok((!existed).then_some(reservation))
    }

    fn reserve_clients(
        global: PCWSTR,
        legacy: PCWSTR,
    ) -> windows::core::Result<Option<Vec<Reservation>>> {
        let Some(machine) = reserve(global)? else {
            return Ok(None);
        };
        // Older Desktop/Lite releases only take this session-local name. Hold
        // it too, so upgrading one build does not allow the other to start.
        let Some(session) = reserve(legacy)? else {
            return Ok(None);
        };
        Ok(Some(vec![machine, session]))
    }

    pub fn acquire() -> bool {
        match reserve_clients(
            w!("Global\\SwiftTunnelSingleClient"),
            w!("SwiftTunnelSingleClient"),
        ) {
            Ok(Some(reservations)) => {
                // Keep handles alive until explicit release() or process exit.
                *HELD_RESERVATIONS.lock() = Some(reservations);
                PROCESS_RESERVED.store(true, Ordering::Release);
                true
            }
            Ok(None) => {
                log::info!("another SwiftTunnel client is already running; focusing it");
                focus_running_client();
                false
            }
            Err(error) => {
                log::error!("Could not reserve the single-client lock: {error}");
                let message: Vec<u16> = format!(
                    "SwiftTunnel could not check whether another copy is running. Close other SwiftTunnel windows and try again.\n\nWindows reported: {error}"
                ).encode_utf16().chain(Some(0)).collect();
                unsafe {
                    let _ = MessageBoxW(
                        None,
                        PCWSTR(message.as_ptr()),
                        w!("SwiftTunnel"),
                        MB_OK | MB_ICONERROR,
                    );
                }
                false
            }
        }
    }

    /// Release the single-client lock before spawning a replacement elevated
    /// instance so the child process does not immediately exit.
    pub fn release() {
        let _ = HELD_RESERVATIONS.lock().take();
        PROCESS_RESERVED.store(false, Ordering::Release);
    }

    /// Relaunch the current executable elevated via Windows UAC (`runas`).
    /// Releases the single-client mutex first; if UAC is cancelled or fails,
    /// re-acquires the lock so the current window remains protected.
    pub fn relaunch_as_admin() -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate SwiftTunnel executable: {e}"))?;
        let exe_wide: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let verb_wide: Vec<u16> = "runas\0".encode_utf16().collect();

        let was_reserved = PROCESS_RESERVED.load(Ordering::Acquire);
        if was_reserved {
            release();
        }
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb_wide.as_ptr()),
                PCWSTR(exe_wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (result.0 as isize) <= 32 {
            if was_reserved {
                let _ = acquire();
            }
            return Err("Administrator elevation was cancelled or blocked by Windows.".into());
        }
        Ok(())
    }

    /// Apply the embedded executable icon (resource ID 1) to our top-level window
    /// (`WM_SETICON` for both taskbar/Alt-Tab and titlebar).
    pub fn apply_embedded_icon_to_window(window_title: &str) {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::WindowsAndMessaging::{
            ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, LoadImageW, SendMessageW,
            WM_SETICON,
        };

        let title_wide: Vec<u16> = window_title.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let Ok(hwnd) = FindWindowW(None, PCWSTR(title_wide.as_ptr())) else {
                return;
            };
            if hwnd.0.is_null() {
                return;
            }
            let Ok(hinstance) = GetModuleHandleW(None) else {
                return;
            };
            let res_id = PCWSTR(1usize as *const u16);
            if let Ok(big_icon) = LoadImageW(
                Some(hinstance.into()),
                res_id,
                IMAGE_ICON,
                0,
                0,
                LR_DEFAULTSIZE | LR_SHARED,
            ) {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(big_icon.0 as isize)),
                );
            }
            if let Ok(small_icon) = LoadImageW(
                Some(hinstance.into()),
                res_id,
                IMAGE_ICON,
                16,
                16,
                LR_SHARED,
            ) {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(small_icon.0 as isize)),
                );
            }
        }
    }

    /// A helper must hold both client names for the entire cleanup, rather
    /// than just checking whether they exist before changing shared state.
    pub struct CleanupReservation {
        _reservations: Vec<Reservation>,
    }

    fn cleanup_reservation_with(
        process_reserved: bool,
        global: PCWSTR,
        legacy: PCWSTR,
    ) -> Result<CleanupReservation, String> {
        // The UI's lifetime reservation already protects its own cleanup.
        // Helper processes enter before acquire(), so they need their own.
        let reservations = if process_reserved {
            Vec::new()
        } else {
            reserve_clients(global, legacy)
                .map_err(|error| format!("Could not check whether SwiftTunnel is still running. Close its windows and tray icon, then retry cleanup. Windows reported: {error}"))?
                .ok_or_else(|| "Close SwiftTunnel and SwiftTunnel Lite, including their tray icons, then retry cleanup.".to_string())?
        };
        Ok(CleanupReservation {
            _reservations: reservations,
        })
    }

    pub fn reserve_cleanup() -> Result<CleanupReservation, String> {
        cleanup_reservation_with(
            PROCESS_RESERVED.load(Ordering::Acquire),
            w!("Global\\SwiftTunnelSingleClient"),
            w!("SwiftTunnelSingleClient"),
        )
    }

    fn focus_running_client() {
        for title in [w!("SwiftTunnel"), w!("SwiftTunnel Lite")] {
            // SAFETY: both strings are static and NUL-terminated. Window calls
            // are best effort; another session's window is not accessible here.
            unsafe {
                let Ok(window) = FindWindowW(None, title) else {
                    continue;
                };
                if window.0.is_null() {
                    continue;
                }
                if IsIconic(window).as_bool() {
                    let _ = ShowWindow(window, SW_RESTORE);
                } else if !IsWindowVisible(window).as_bool() {
                    let _ = ShowWindow(window, SW_SHOW);
                }
                let _ = SetForegroundWindow(window);
                return;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows::Win32::System::Threading::CreateEventW;

        fn name(global: bool) -> Vec<u16> {
            format!(
                "{}SwiftTunnel-instance-test-{:032x}",
                if global { "Global\\" } else { "" },
                rand::random::<u128>()
            )
            .encode_utf16()
            .chain(Some(0))
            .collect()
        }

        #[test]
        fn cleanup_refuses_a_live_client_and_holds_both_names_until_it_finishes() {
            let machine = name(true);
            let session = name(false);
            let global = PCWSTR(machine.as_ptr());
            let legacy = PCWSTR(session.as_ptr());
            let client = reserve_clients(global, legacy).unwrap().unwrap();
            assert!(cleanup_reservation_with(false, global, legacy).is_err());
            // The client itself may clean up under its permanent reservation.
            let own_cleanup = cleanup_reservation_with(true, global, legacy).unwrap();
            drop(own_cleanup);
            assert!(reserve_clients(global, legacy).unwrap().is_none());
            drop(client);
            let helper = cleanup_reservation_with(false, global, legacy).unwrap();
            assert!(reserve(global).unwrap().is_none());
            assert!(reserve(legacy).unwrap().is_none());
            drop(helper);
            assert!(reserve_clients(global, legacy).unwrap().is_some());
        }

        #[test]
        fn legacy_client_or_unreadable_reservation_cannot_authorize_cleanup() {
            let machine = name(true);
            let session = name(false);
            let global = PCWSTR(machine.as_ptr());
            let legacy = PCWSTR(session.as_ptr());
            let client = reserve(legacy).unwrap().unwrap();
            assert!(cleanup_reservation_with(false, global, legacy).is_err());
            assert!(
                reserve(global).unwrap().is_some(),
                "failed admission releases its new handle"
            );
            drop(client);
            let event = Reservation(unsafe { CreateEventW(None, false, false, legacy).unwrap() });
            assert!(cleanup_reservation_with(false, global, legacy).is_err());
            assert!(reserve(global).unwrap().is_some());
            drop(event);
        }

        #[test]
        fn machine_reservation_excludes_a_different_session_name_until_released() {
            let machine = name(true);
            let first_session = name(false);
            let second_session = name(false);
            let first = reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(first_session.as_ptr()))
                .unwrap()
                .unwrap();
            assert!(
                reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(second_session.as_ptr()))
                    .unwrap()
                    .is_none()
            );
            drop(first);
            assert!(
                reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(second_session.as_ptr()))
                    .unwrap()
                    .is_some()
            );
        }

        #[test]
        fn legacy_client_prevents_startup_and_does_not_leak_machine_reservation() {
            let machine = name(true);
            let session = name(false);
            let legacy = reserve(PCWSTR(session.as_ptr())).unwrap().unwrap();
            assert!(
                reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(session.as_ptr()))
                    .unwrap()
                    .is_none()
            );
            assert!(reserve(PCWSTR(machine.as_ptr())).unwrap().is_some());
            drop(legacy);
            assert!(
                reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(session.as_ptr()))
                    .unwrap()
                    .is_some()
            );
        }

        #[test]
        fn an_object_type_collision_refuses_startup_and_releases_other_handles() {
            let machine = name(true);
            let session = name(false);
            let event = Reservation(unsafe {
                CreateEventW(None, false, false, PCWSTR(session.as_ptr())).unwrap()
            });
            assert!(reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(session.as_ptr())).is_err());
            assert!(reserve(PCWSTR(machine.as_ptr())).unwrap().is_some());
            drop(event);
            assert!(
                reserve_clients(PCWSTR(machine.as_ptr()), PCWSTR(session.as_ptr()))
                    .unwrap()
                    .is_some()
            );
        }
    }
}

#[cfg(windows)]
pub use imp::{
    acquire, apply_embedded_icon_to_window, relaunch_as_admin, release, reserve_cleanup,
};

#[cfg(not(windows))]
pub fn acquire() -> bool {
    true
}

#[cfg(not(windows))]
pub fn release() {}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Administrator elevation is only supported on Windows.".into())
}

#[cfg(not(windows))]
pub fn apply_embedded_icon_to_window(_window_title: &str) {}

#[cfg(not(windows))]
pub fn reserve_cleanup() -> Result<(), String> {
    Ok(())
}
