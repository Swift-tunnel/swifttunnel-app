//! Connect screen: 2-column hero card, GPU-accelerated live throughput sparkline,
//! compact 4-column metrics strip, unified routing toggles, and relay regions picker.

use gpui::{
    Bounds, Context, Div, FontWeight, InteractiveElement, ParentElement, PathBuilder, Pixels,
    Point, SharedString, StatefulInteractiveElement, Styled, canvas, div, fill, point, px, rgba,
    size,
};

use crate::assets::{ICON_ACTIVITY, ICON_CHECK, ICON_GLOBE, ICON_POWER, ICON_REFRESH, ICON_SHIELD};
use crate::backend::{BackendCommand, THROUGHPUT_HISTORY_CAPACITY, VpnStatus};
use crate::theme::{
    self, FONT_MONO, accent_hover, accent_primary, bg_base, bg_card, bg_hover, bg_selected,
    bg_well, border_default, border_subtle, border_well, format_rate_bps, hairline_divider, icon,
    latency_badge, secondary_button, status_connected, status_connected_bg,
    status_connected_border, status_dot, status_error, status_error_bg, status_error_bg_hover,
    status_error_border, status_inactive, status_pill, status_warning, status_warning_bg,
    status_warning_border, surface_card, text_muted, text_primary, text_secondary, toggle_pill,
};
use crate::ui::SwiftTunnelView;

pub fn render_connect(view: &SwiftTunnelView, cx: &mut Context<SwiftTunnelView>) -> Div {
    let snap = &view.snapshot;

    let selected_region_name = snap
        .regions
        .iter()
        .find(|r| r.id == snap.selected_region)
        .map(|r| r.name.clone())
        .unwrap_or_else(|| title_case_slug(&snap.selected_region));

    let (hero_title, hero_endpoint, pill) = match &snap.vpn {
        VpnStatus::Connected {
            region,
            endpoint,
            relay_status,
            ..
        } => {
            let connected_name = snap
                .regions
                .iter()
                .find(|r| r.id == *region)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| title_case_slug(region));
            let pill = match relay_status.as_deref() {
                Some("stale") => status_pill(
                    "DEGRADED",
                    status_warning(),
                    status_warning(),
                    status_warning_bg(),
                    status_warning_border(),
                ),
                Some("dead") => status_pill(
                    "RECOVERING",
                    status_error(),
                    status_error(),
                    status_error_bg(),
                    status_error_border(),
                ),
                _ => status_pill(
                    "CONNECTED",
                    status_connected(),
                    status_connected(),
                    status_connected_bg(),
                    status_connected_border(),
                ),
            };
            (connected_name, endpoint.clone(), pill)
        }
        VpnStatus::Connecting(step) => (
            if snap.auto_routing_enabled {
                "Auto Route".to_string()
            } else {
                selected_region_name.clone()
            },
            step.clone(),
            status_pill(
                "CONNECTING",
                status_warning(),
                status_warning(),
                status_warning_bg(),
                status_warning_border(),
            ),
        ),
        VpnStatus::Disconnecting => (
            selected_region_name.clone(),
            "Restoring direct route...".to_string(),
            status_pill(
                "DISCONNECTING",
                status_warning(),
                status_warning(),
                status_warning_bg(),
                status_warning_border(),
            ),
        ),
        VpnStatus::Error(_) => (
            selected_region_name.clone(),
            "Connection interrupted".to_string(),
            status_pill(
                "ERROR",
                status_error(),
                status_error(),
                status_error_bg(),
                status_error_border(),
            ),
        ),
        VpnStatus::Disconnected => {
            let title = if snap.auto_routing_enabled {
                "Auto Route".to_string()
            } else {
                selected_region_name.clone()
            };
            let subtitle = if snap.auto_routing_enabled {
                "Lowest-latency relay selected automatically".to_string()
            } else {
                format!("Pinned relay region · {}", snap.selected_region)
            };
            (
                title,
                subtitle,
                status_pill(
                    "DISCONNECTED",
                    status_inactive(),
                    text_secondary(),
                    bg_well(),
                    border_well(),
                ),
            )
        }
    };

    let display_ping = snap.live_ping_ms.or_else(|| {
        if snap.auto_routing_enabled {
            snap.regions.iter().filter_map(|r| r.best_latency_ms).min()
        } else {
            snap.regions
                .iter()
                .find(|r| r.id == snap.selected_region)
                .and_then(|r| r.best_latency_ms)
        }
    });

    let ping_text = match display_ping {
        Some(ms) => format!("{ms} ms"),
        None => "-- ms".to_string(),
    };

    let action_btn = if snap.vpn.is_connected() {
        div()
            .id("connect-primary-btn")
            .w(px(148.0))
            .h(px(42.0))
            .rounded(px(8.0))
            .bg(status_error_bg())
            .border_1()
            .border_color(status_error_border())
            .hover(|s| s.bg(status_error_bg_hover()).border_color(status_error()))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .text_color(status_error())
            .text_size(px(13.5))
            .font_weight(FontWeight::SEMIBOLD)
            .on_click(cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::Disconnect);
            }))
            .child(icon(ICON_POWER, 15.0, status_error()))
            .child("Disconnect")
    } else if snap.vpn.is_busy() {
        div()
            .id("connect-primary-btn")
            .w(px(148.0))
            .h(px(42.0))
            .rounded(px(8.0))
            .bg(bg_selected())
            .border_1()
            .border_color(border_default())
            .flex()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .text_color(text_secondary())
            .text_size(px(13.5))
            .font_weight(FontWeight::MEDIUM)
            .opacity(0.75)
            .child(icon(ICON_POWER, 15.0, text_secondary()))
            .child("Working...")
    } else if !snap.auth.is_signed_in() {
        div()
            .id("connect-primary-btn")
            .w(px(164.0))
            .h(px(42.0))
            .rounded(px(8.0))
            .bg(accent_primary())
            .hover(|s| s.bg(accent_hover()))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .text_color(bg_base())
            .text_size(px(13.0))
            .font_weight(FontWeight::SEMIBOLD)
            .on_click(cx.listener(|this, _, _, cx| {
                this.offline_mode = false;
                this.backend.send(BackendCommand::StartBrowserLogin);
                cx.notify();
            }))
            .child("Sign In to Connect")
    } else {
        div()
            .id("connect-primary-btn")
            .w(px(148.0))
            .h(px(42.0))
            .rounded(px(8.0))
            .bg(accent_primary())
            .hover(|s| s.bg(accent_hover()))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .text_color(bg_base())
            .text_size(px(13.5))
            .font_weight(FontWeight::SEMIBOLD)
            .on_click(cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::Connect);
            }))
            .child(icon(ICON_POWER, 15.0, bg_base()))
            .child("Connect")
    };

    // ── Hero Card ────────────────────────────────────────────────────────────
    let hero = surface_card()
        .p(px(22.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(20.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .min_w_0()
                .child(div().flex().items_center().child(pill))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(22.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(text_primary())
                                .child(hero_title),
                        )
                        .child(
                            div()
                                .font_family(FONT_MONO)
                                .text_size(px(12.0))
                                .text_color(text_muted())
                                .child(hero_endpoint),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .mt(px(4.0))
                        .child(status_dot(theme::latency_color(display_ping), 8.0))
                        .child(
                            div()
                                .font_family(FONT_MONO)
                                .text_size(px(30.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child(ping_text),
                        )
                        .when_some(snap.ping_p50_ms, |el, p50| {
                            el.child(
                                div()
                                    .font_family(FONT_MONO)
                                    .text_size(px(11.5))
                                    .text_color(text_muted())
                                    .child(format!(
                                        "p50 {p50} ms · loss {:.0}%",
                                        snap.ping_loss_pct
                                    )),
                            )
                        }),
                ),
        )
        .child(div().flex_shrink_0().child(action_btn));

    // ── Live Throughput Sparkline + 4-Column Metric Strip ────────────────────
    let peak_bps = snap
        .throughput_history
        .iter()
        .flat_map(|&(tx, rx)| [tx, rx])
        .max()
        .unwrap_or(0);

    let driver_val = if !snap.driver_available {
        "Missing".to_string()
    } else if snap.vpn.is_connected() {
        if let VpnStatus::Connected {
            tunneled_processes, ..
        } = &snap.vpn
        {
            format!("Active · {} proc", tunneled_processes.len())
        } else {
            "Active".to_string()
        }
    } else {
        "Ready".to_string()
    };

    let driver_dot = if !snap.driver_available {
        status_error()
    } else if snap.vpn.is_connected() {
        status_connected()
    } else {
        status_inactive()
    };

    let game_ping_val = match snap.live_ping_ms {
        Some(ms) => format!("{ms} ms"),
        None => "--".to_string(),
    };

    let telemetry_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .pt(px(14.0))
                .pb(px(6.0))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(7.0))
                                .child(icon(ICON_ACTIVITY, 14.0, text_muted()))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(text_secondary())
                                        .child("Live Throughput"),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .child(legend_item("RX", status_connected()))
                                .child(legend_item("TX", text_secondary())),
                        ),
                )
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(text_muted())
                        .child(format!("Peak {}", format_rate_bps(peak_bps))),
                ),
        )
        .child(
            div()
                .px(px(18.0))
                .pb(px(12.0))
                .child(render_throughput_sparkline(snap.throughput_history.clone())),
        )
        .child(hairline_divider())
        .child(
            div()
                .flex()
                .w_full()
                .child(metric_cell(
                    "Upload",
                    format_rate_bps(snap.upload_bps),
                    None,
                    false,
                ))
                .child(metric_cell(
                    "Download",
                    format_rate_bps(snap.download_bps),
                    None,
                    true,
                ))
                .child(metric_cell(
                    "Game Ping",
                    game_ping_val,
                    Some(theme::latency_color(snap.live_ping_ms)),
                    true,
                ))
                .child(metric_cell("Driver", driver_val, Some(driver_dot), true)),
        );

    // ── Routing Toggles Card ─────────────────────────────────────────────────
    let routing_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(icon(ICON_SHIELD, 14.0, text_muted()))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_secondary())
                        .child("Routing"),
                ),
        )
        .child(hairline_divider())
        .child(routing_toggle_row(
            "toggle-auto-route",
            "Auto Route",
            "Automatically follow the lowest-latency relay for your active Roblox server.",
            snap.auto_routing_enabled,
            cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::ToggleAutoRouting);
            }),
        ))
        .child(hairline_divider())
        .child(routing_toggle_row(
            "toggle-country-ban",
            "Bypass Country Bans",
            "Tunnel full Roblox control-plane and gameplay traffic for restricted regions.",
            snap.enable_country_ban,
            cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::ToggleCountryBan);
            }),
        ))
        .child(hairline_divider())
        .child(routing_toggle_row(
            "toggle-api-tunneling",
            "API Tunneling",
            "Route Roblox matchmaking and API TCP flows through the selected region.",
            snap.enable_api_tunneling,
            cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::ToggleApiTunneling);
            }),
        ));

    // ── Relay Regions Picker ─────────────────────────────────────────────────
    let mut regions_list = div().flex().flex_col();

    let auto_selected = snap.auto_routing_enabled;
    regions_list = regions_list.child(
        div()
            .id("region-row-auto")
            .flex()
            .items_center()
            .justify_between()
            .px(px(18.0))
            .py(px(11.0))
            .cursor_pointer()
            .bg(if auto_selected {
                bg_selected()
            } else {
                bg_card()
            })
            .hover(|s| {
                s.bg(if auto_selected {
                    bg_selected()
                } else {
                    bg_hover()
                })
            })
            .on_click(cx.listener(|this, _, _, _| {
                if !this.snapshot.auto_routing_enabled {
                    this.backend.send(BackendCommand::ToggleAutoRouting);
                }
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.0))
                    .child(
                        div()
                            .w(px(34.0))
                            .h(px(24.0))
                            .rounded(px(6.0))
                            .bg(bg_well())
                            .border_1()
                            .border_color(border_well())
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon(ICON_GLOBE, 13.0, text_secondary())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(1.5))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(text_primary())
                                    .child("Auto Route"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(text_muted())
                                    .child("Best available relay"),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.0))
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(11.0))
                            .text_color(text_muted())
                            .child(format!("{} regions", snap.regions.len())),
                    )
                    .child(
                        div()
                            .w(px(16.0))
                            .flex()
                            .justify_center()
                            .when(auto_selected, |el| {
                                el.child(icon(ICON_CHECK, 14.0, text_primary()))
                            }),
                    ),
            ),
    );

    if snap.regions.is_empty() {
        let empty_msg = if snap.servers_loading {
            "Fetching relay directory..."
        } else {
            "No regions available. Click Refresh to retry."
        };
        regions_list = regions_list.child(hairline_divider()).child(
            div()
                .px(px(18.0))
                .py(px(18.0))
                .text_size(px(13.0))
                .text_color(text_muted())
                .child(empty_msg),
        );
    } else {
        for (idx, region) in snap.regions.iter().enumerate() {
            let is_selected = !snap.auto_routing_enabled && snap.selected_region == region.id;
            let region_id = region.id.clone();
            let cc = region.country_code.to_uppercase();
            let count_label = format!(
                "{} {}",
                region.server_count,
                if region.server_count == 1 {
                    "server"
                } else {
                    "servers"
                }
            );

            regions_list = regions_list.child(hairline_divider()).child(
                div()
                    .id(("region-row", idx))
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(18.0))
                    .py(px(10.0))
                    .cursor_pointer()
                    .bg(if is_selected {
                        bg_selected()
                    } else {
                        bg_card()
                    })
                    .hover(|s| {
                        s.bg(if is_selected {
                            bg_selected()
                        } else {
                            bg_hover()
                        })
                    })
                    .on_click(cx.listener(move |this, _, _, _| {
                        this.backend
                            .send(BackendCommand::SelectRegion(region_id.clone()));
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .w(px(34.0))
                                    .h(px(24.0))
                                    .rounded(px(6.0))
                                    .bg(bg_well())
                                    .border_1()
                                    .border_color(border_well())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .font_family(FONT_MONO)
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(text_secondary())
                                    .child(cc),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(1.5))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(text_primary())
                                            .child(region.name.clone()),
                                    )
                                    .when(!region.description.is_empty(), |el| {
                                        el.child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(text_muted())
                                                .child(region.description.clone()),
                                        )
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(14.0))
                            .child(
                                div()
                                    .font_family(FONT_MONO)
                                    .text_size(px(11.0))
                                    .text_color(text_muted())
                                    .child(count_label),
                            )
                            .child(
                                div()
                                    .w(px(78.0))
                                    .flex()
                                    .justify_end()
                                    .child(latency_badge(region.best_latency_ms)),
                            )
                            .child(
                                div()
                                    .w(px(16.0))
                                    .flex()
                                    .justify_center()
                                    .when(is_selected, |el| {
                                        el.child(icon(ICON_CHECK, 14.0, text_primary()))
                                    }),
                            ),
                    ),
            );
        }
    }

    let regions_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(11.0))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(icon(ICON_GLOBE, 14.0, text_muted()))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_secondary())
                                .child("Relay Regions"),
                        )
                        .child(
                            div()
                                .font_family(FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(text_muted())
                                .child(format!("· {}", snap.server_list_source)),
                        ),
                )
                .child(
                    secondary_button(
                        "refresh-servers-btn",
                        if snap.servers_loading {
                            "Refreshing..."
                        } else {
                            "Refresh"
                        },
                    )
                    .h(px(28.0))
                    .px(px(10.0))
                    .text_size(px(12.0))
                    .child(icon(ICON_REFRESH, 12.5, text_secondary()))
                    .on_click(cx.listener(|this, _, _, _| {
                        this.backend.send(BackendCommand::RefreshServers);
                    })),
                ),
        )
        .child(hairline_divider())
        .child(regions_list);

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .w_full()
        .child(hero)
        .child(telemetry_card)
        .child(routing_card)
        .child(regions_card)
}

fn render_throughput_sparkline(history: Vec<(u64, u64)>) -> Div {
    div()
        .w_full()
        .h(px(64.0))
        .rounded(px(8.0))
        .bg(bg_well())
        .border_1()
        .border_color(border_well())
        .overflow_hidden()
        .child(
            canvas(
                move |_bounds, _window, _cx| history,
                move |bounds: Bounds<Pixels>, samples: Vec<(u64, u64)>, window, _cx| {
                    let w: f32 = bounds.size.width.into();
                    let h: f32 = bounds.size.height.into();
                    if w <= 4.0 || h <= 4.0 {
                        return;
                    }

                    let ox: f32 = bounds.origin.x.into();
                    let oy: f32 = bounds.origin.y.into();

                    // Paint 3 subtle horizontal gridlines.
                    for frac in [0.25_f32, 0.50_f32, 0.75_f32] {
                        let y = oy + h * frac;
                        window.paint_quad(fill(
                            Bounds::new(point(px(ox), px(y)), size(px(w), px(1.0))),
                            rgba(0x18181dff),
                        ));
                    }

                    let pad_x = 6.0_f32;
                    let pad_top = 8.0_f32;
                    let pad_bottom = 6.0_f32;
                    let plot_w = (w - pad_x * 2.0).max(1.0);
                    let plot_h = (h - pad_top - pad_bottom).max(1.0);
                    let base_y = oy + h - pad_bottom;

                    // Pad left with zeros so the sparkline scrolls smoothly right-to-left.
                    let slot_count = THROUGHPUT_HISTORY_CAPACITY.max(2);
                    let mut rx_series = vec![0_u64; slot_count];
                    let mut tx_series = vec![0_u64; slot_count];
                    let take = samples.len().min(slot_count);
                    let offset = slot_count - take;
                    for (i, &(tx, rx)) in samples[samples.len() - take..].iter().enumerate() {
                        tx_series[offset + i] = tx;
                        rx_series[offset + i] = rx;
                    }

                    let max_val = rx_series
                        .iter()
                        .chain(tx_series.iter())
                        .copied()
                        .max()
                        .unwrap_or(0)
                        .max(1024) as f32;

                    let to_points = |series: &[u64]| -> Vec<Point<Pixels>> {
                        let denom = (series.len().saturating_sub(1)).max(1) as f32;
                        series
                            .iter()
                            .enumerate()
                            .map(|(i, &val)| {
                                let x = ox + pad_x + (i as f32 / denom) * plot_w;
                                let norm = (val as f32 / max_val).clamp(0.0, 1.0);
                                let y = base_y - norm * plot_h;
                                point(px(x), px(y))
                            })
                            .collect()
                    };

                    let rx_pts = to_points(&rx_series);
                    let tx_pts = to_points(&tx_series);

                    // Soft emerald area fill under RX curve.
                    if let Some((&first, &last)) = rx_pts.first().zip(rx_pts.last()) {
                        let mut area = PathBuilder::fill();
                        area.move_to(point(first.x, px(base_y)));
                        area.line_to(first);
                        append_smooth_polyline(&mut area, &rx_pts);
                        area.line_to(point(last.x, px(base_y)));
                        area.close();
                        if let Ok(path) = area.build() {
                            window.paint_path(path, rgba(0x10b9811e));
                        }
                    }

                    // Crisp TX stroke (subtle silver-zinc).
                    if let Some(&first) = tx_pts.first() {
                        let mut stroke = PathBuilder::stroke(px(1.25));
                        stroke.move_to(first);
                        append_smooth_polyline(&mut stroke, &tx_pts);
                        if let Ok(path) = stroke.build() {
                            window.paint_path(path, rgba(0x9a9aa688));
                        }
                    }

                    // Crisp RX stroke (emerald).
                    if let Some(&first) = rx_pts.first() {
                        let mut stroke = PathBuilder::stroke(px(1.75));
                        stroke.move_to(first);
                        append_smooth_polyline(&mut stroke, &rx_pts);
                        if let Ok(path) = stroke.build() {
                            window.paint_path(path, status_connected());
                        }
                    }
                },
            )
            .size_full(),
        )
}

fn append_smooth_polyline(builder: &mut PathBuilder, pts: &[Point<Pixels>]) {
    if pts.len() < 2 {
        return;
    }
    for i in 1..pts.len() {
        let prev = pts[i - 1];
        let curr = pts[i];
        let mid_x: f32 = (f32::from(prev.x) + f32::from(curr.x)) * 0.5;
        let mid_y: f32 = (f32::from(prev.y) + f32::from(curr.y)) * 0.5;
        builder.curve_to(point(px(mid_x), px(mid_y)), prev);
    }
    if let Some(&last) = pts.last() {
        builder.line_to(last);
    }
}

fn legend_item(label: &'static str, color: gpui::Rgba) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(5.0))
        .child(status_dot(color, 6.0))
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(10.5))
                .text_color(text_muted())
                .child(label),
        )
}

fn metric_cell(
    label: &'static str,
    value: String,
    dot_color: Option<gpui::Rgba>,
    left_border: bool,
) -> Div {
    let mut value_row = div().flex().items_center().gap(px(7.0));
    if let Some(color) = dot_color {
        value_row = value_row.child(status_dot(color, 6.5));
    }
    value_row = value_row.child(
        div()
            .font_family(FONT_MONO)
            .text_size(px(14.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(text_primary())
            .truncate()
            .child(value),
    );

    let mut cell = div()
        .flex_1()
        .min_w_0()
        .px(px(18.0))
        .py(px(13.0))
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(
            div()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(text_muted())
                .child(label),
        )
        .child(value_row);
    if left_border {
        cell = cell.border_l_1().border_color(border_subtle());
    }
    cell
}

fn routing_toggle_row(
    id: &'static str,
    title: &'static str,
    desc: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> Div {
    div()
        .px(px(18.0))
        .py(px(13.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_primary())
                        .child(SharedString::from(title)),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(text_secondary())
                        .child(SharedString::from(desc)),
                ),
        )
        .child(toggle_pill(id, active).on_click(on_click))
}

fn title_case_slug(slug: &str) -> String {
    slug.split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

trait DivCond: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
    fn when_some<T>(self, opt: Option<T>, f: impl FnOnce(Self, T) -> Self) -> Self {
        match opt {
            Some(v) => f(self, v),
            None => self,
        }
    }
}

impl DivCond for Div {}
