//! SwiftTunnel native GPUI desktop application entry point.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod assets;
mod backend;
mod errors;
mod theme;
mod ui;

use std::path::PathBuf;

use gpui::{
    App, AppContext, Application, Bounds, SharedString, TitlebarOptions, WindowBounds,
    WindowOptions, px, size,
};
use log::{error, info, warn};
use swifttunnel_core::rolling_log::RollingLog;

use crate::backend::{BackendCommand, BackendHandle};
use crate::ui::SwiftTunnelView;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

fn init_logging() {
    let log_dir = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("SwiftTunnel")
        .join("logs");

    let mut builder = env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or("info,gpui=warn,blade_graphics=warn,naga=warn"),
    );

    if std::fs::create_dir_all(&log_dir).is_ok() {
        let current = log_dir.join("swifttunnel-gui.log");
        let previous = log_dir.join("swifttunnel-gui.prev.log");
        if let Ok(rolling) = RollingLog::open(&current, &previous, MAX_LOG_BYTES) {
            builder.target(env_logger::Target::Pipe(Box::new(rolling)));
        }
    }

    let _ = builder.try_init();
}

fn main() {
    init_logging();

    // Auto-elevate on launch (unless explicitly launched with --no-elevate) so
    // split-tunneling, driver setup, ETW FPS, and system optimizations work out
    // of the box. If UAC is declined, fall back cleanly to Standard User mode
    // where one-click "Restart as Admin" buttons remain available.
    let skip_auto_elevate = std::env::args().any(|arg| arg == "--no-elevate");
    if !skip_auto_elevate && !swifttunnel_core::is_administrator() {
        info!("Launching elevated SwiftTunnel instance via UAC...");
        if swifttunnel_core::single_client::relaunch_as_admin().is_ok() {
            return;
        }
        warn!("UAC elevation declined or unavailable; continuing in Standard User mode.");
    }

    if !swifttunnel_core::single_client::acquire() {
        info!("Another SwiftTunnel instance is already running; exiting.");
        return;
    }

    swifttunnel_core::auth::set_client_version(env!("CARGO_PKG_VERSION"));
    info!("Starting SwiftTunnel GPUI v{}", env!("CARGO_PKG_VERSION"));

    let backend = BackendHandle::spawn();
    let backend_for_quit = backend.clone();
    let backend_for_window = backend.clone();

    Application::new()
        .with_assets(assets::EmbeddedAssets)
        .run(move |cx: &mut App| {
            if let Err(err) = cx.text_system().add_fonts(assets::bundled_fonts()) {
                warn!("Failed to register bundled Geist fonts: {err}");
            }

            cx.on_window_closed(|cx| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let quit_handle = backend_for_quit.clone();
            cx.on_app_quit(move |_| {
                let handle = quit_handle.clone();
                async move {
                    info!("Quit requested; signaling backend shutdown");
                    handle.send(BackendCommand::Shutdown);
                }
            })
            .detach();

            let bounds = Bounds::centered(None, size(px(1080.0), px(700.0)), cx);
            let open_result = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(880.0), px(600.0))),
                    titlebar: Some(TitlebarOptions {
                        title: Some(SharedString::from("SwiftTunnel")),
                        appears_transparent: true,
                        traffic_light_position: None,
                    }),
                    app_id: Some("net.swifttunnel.desktop".to_string()),
                    ..Default::default()
                },
                move |_, cx| {
                    let handle = backend_for_window.clone();
                    cx.new(|cx| SwiftTunnelView::new(handle, cx))
                },
            );

            match open_result {
                Ok(_) => {
                    swifttunnel_core::single_client::apply_embedded_icon_to_window("SwiftTunnel");
                    cx.activate(true);
                }
                Err(err) => {
                    error!("Failed to open SwiftTunnel GPUI window: {err}");
                    warn!("Exiting due to window creation failure");
                    cx.quit();
                }
            }
        });

    backend.shutdown_and_join();
}
