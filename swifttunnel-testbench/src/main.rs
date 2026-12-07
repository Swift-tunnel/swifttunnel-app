use serde::Serialize;
use swifttunnel_core::vpn::{
    BindingPreflightInfo, NetworkAdapterInfo, SplitTunnelDriver, list_network_adapters,
    preflight_binding,
};

#[derive(Serialize)]
struct DiagnosticReport {
    driver_available: bool,
    adapters: Vec<NetworkAdapterInfo>,
    preflight: Option<BindingPreflightInfo>,
    preflight_error: Option<String>,
}

fn main() {
    let adapters = list_network_adapters().unwrap_or_default();
    let (preflight, preflight_error) = match preflight_binding(None) {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err.to_string())),
    };
    let report = DiagnosticReport {
        driver_available: SplitTunnelDriver::is_available(),
        adapters,
        preflight,
        preflight_error,
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("Failed to serialize diagnostic report: {err}");
            std::process::exit(1);
        }
    }
}
