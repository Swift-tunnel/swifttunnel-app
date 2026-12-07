//! Registering a client to start with Windows.
//!
//! Shared, because both clients offer the switch and there is nothing about
//! writing a registry value that either should have its own version of.
//!
//! # Why the value name is a parameter
//!
//! The two clients are separate executables, so the Run entry has to name one
//! of them. They write under different names, which means enabling the switch
//! in Lite starts Lite and enabling it in the full app starts the full app,
//! rather than the two overwriting each other's path under a shared key every
//! time one of them launches.
//!
//! The saved setting is still shared, so turning it on in one turns the switch
//! on in the other's UI too. If both end up registered, the single-client lock
//! sorts it out: the second to launch focuses the first and exits.
//! Turning it off removes both clients' entries, matching the shared switch.

use std::path::Path;

/// Passed to a client started by Windows at sign-in, so it can come up quietly.
pub const STARTUP_FLAG: &str = "--startup";

/// Where Windows looks for things to start at sign-in.
pub const RUN_KEY_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

/// The Run entry the full app registers under.
pub const RUN_VALUE_APP: &str = "SwiftTunnel";
/// The Run entry SwiftTunnel Lite registers under.
pub const RUN_VALUE_LITE: &str = "SwiftTunnelLite";

#[cfg(windows)]
fn startup_command_for_exe(exe_path: &Path) -> String {
    format!("\"{}\" {}", exe_path.display(), STARTUP_FLAG)
}

#[cfg(windows)]
fn sync_elevated_logon_task(exe_path: &Path, enabled: bool) -> Result<(), String> {
    if enabled {
        let task_cmd = format!("\"{}\" {}", exe_path.display(), STARTUP_FLAG);
        let output = crate::hidden_command("schtasks")
            .args([
                "/Create",
                "/TN",
                RUN_VALUE_APP,
                "/TR",
                &task_cmd,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .output()
            .map_err(|e| format!("Failed to run schtasks: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!("Failed to register elevated logon task: {stderr}"));
        }
    } else {
        let _ = crate::hidden_command("schtasks")
            .args(["/Delete", "/TN", RUN_VALUE_APP, "/F"])
            .output();
    }
    Ok(())
}

/// Register this executable, or disable startup for both SwiftTunnel clients.
#[cfg(windows)]
pub fn sync_run_on_startup(value_name: &str, enabled: bool) -> Result<(), String> {
    use std::io::ErrorKind;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    if enabled {
        let exe_path =
            std::env::current_exe().map_err(|e| format!("Failed to resolve executable: {}", e))?;

        // Windows silently ignores HKCU\...\Run entries for requireAdministrator
        // executables. When elevated, register an ONLOGON /RL HIGHEST scheduled
        // task so Start with Windows launches SwiftTunnel cleanly without UAC.
        if value_name == RUN_VALUE_APP && crate::utils::is_administrator() {
            sync_elevated_logon_task(&exe_path, true)?;
            if let Ok(run_key) = hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_SET_VALUE) {
                let _ = run_key.delete_value(RUN_VALUE_APP);
            }
            return Ok(());
        }

        let command = startup_command_for_exe(&exe_path);
        let (run_key, _) = hkcu
            .create_subkey_with_flags(RUN_KEY_PATH, KEY_QUERY_VALUE | KEY_SET_VALUE)
            .map_err(|e| format!("Failed to open startup registry key: {}", e))?;
        // Theme and window-position saves also visit this path. An existing
        // matching value needs no registry write. Unreadable/different values
        // still take the ordinary write-and-report-error path.
        if crate::registry_value::read::<String>(&run_key, value_name)
            .ok()
            .flatten()
            .as_deref()
            == Some(command.as_str())
        {
            return Ok(());
        }
        run_key
            .set_value(value_name, &command)
            .map_err(|e| format!("Failed to set startup registry value: {}", e))?;
    } else {
        let _ = sync_elevated_logon_task(Path::new(""), false);
        let run_key = match hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_SET_VALUE) {
            Ok(key) => key,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("Failed to open startup registry key: {error}")),
        };
        // Desktop and Lite share the preference. Leaving the other entry
        // enabled would still launch SwiftTunnel while the switch says Off.
        for value in [RUN_VALUE_APP, RUN_VALUE_LITE] {
            if let Err(e) = run_key.delete_value(value)
                && e.kind() != ErrorKind::NotFound
            {
                return Err(format!("Failed to remove startup registry value: {}", e));
            }
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn sync_run_on_startup(_value_name: &str, _enabled: bool) -> Result<(), String> {
    Ok(())
}

/// Read one startup command without allowing its stored size to control memory.
#[cfg(windows)]
pub fn registered_command(value_name: &str) -> Result<Option<String>, String> {
    use std::io::ErrorKind;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE};

    let run_key = match RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY_PATH, KEY_QUERY_VALUE)
    {
        Ok(key) => key,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Failed to open startup registry key: {error}")),
    };
    crate::registry_value::read(&run_key, value_name)
        .map_err(|error| format!("Failed to read startup registry value: {error}"))
}

/// Whether Windows started this process at sign-in.
pub fn launched_from_startup_flag() -> bool {
    std::env::args_os().skip(1).any(|arg| arg == STARTUP_FLAG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn startup_command_quotes_exe_path_and_appends_flag() {
        let cmd =
            startup_command_for_exe(Path::new("C:\\Program Files\\SwiftTunnel\\SwiftTunnel.exe"));
        assert!(cmd.starts_with("\"C:\\Program Files\\SwiftTunnel\\SwiftTunnel.exe\""));
        assert!(cmd.ends_with("--startup"));
    }

    #[test]
    fn the_two_clients_register_under_different_names() {
        // If these ever collide, enabling the switch in one client silently
        // repoints the other's Run entry at the wrong executable.
        assert_ne!(RUN_VALUE_APP, RUN_VALUE_LITE);
    }
}

/// Remove every SwiftTunnel Run entry, whichever client wrote it.
///
/// For uninstall. The entries are written by the clients at runtime rather than
/// by the installer, so Windows Installer does not know they exist and will not
/// take them away: without this, uninstalling leaves one or two startup entries
/// pointing at an executable that is no longer there. Windows fails them
/// silently at sign-in, so nobody reports it, but the litter is real and it is
/// two values.
///
/// Best effort, and deliberately not an error when there is nothing to remove:
/// this runs during uninstall, where failing loudly buys nothing.
#[cfg(windows)]
pub fn remove_all_run_entries() {
    use std::io::ErrorKind;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(run_key) = hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_SET_VALUE) else {
        return;
    };

    // Leave the other client's entry alone while that client is installed.
    //
    // This removed both unconditionally, so uninstalling either one stopped
    // the survivor launching at login. Nothing announced it: the uninstall
    // succeeded, the remaining app still worked when opened by hand, and it
    // simply never came back after a restart. Removing a stale entry for a
    // product that is gone is still worth doing, so only a present client is
    // spared.
    let other = match crate::installed_clients::other_client_still_installed() {
        Ok(other) => other,
        Err(error) => {
            log::warn!(
                "Startup entries were left untouched because the other client's installation could not be checked: {error}"
            );
            return;
        }
    };
    let spare = other.map(|other| {
        // The display names carry a space, the Run value names do not.
        if other == crate::installed_clients::FULL_APP {
            RUN_VALUE_APP
        } else {
            RUN_VALUE_LITE
        }
    });

    for value in [RUN_VALUE_APP, RUN_VALUE_LITE] {
        if spare == Some(value) {
            log::info!("leaving the {value} startup entry: that client is still installed");
            continue;
        }
        if value == RUN_VALUE_APP {
            let _ = sync_elevated_logon_task(Path::new(""), false);
        }
        match run_key.delete_value(value) {
            Ok(()) => log::info!("removed the {value} startup entry"),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => log::warn!("could not remove the {value} startup entry: {e}"),
        }
    }
}

#[cfg(not(windows))]
pub fn remove_all_run_entries() {}
