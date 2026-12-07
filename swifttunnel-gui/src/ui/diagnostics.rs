//! Diagnostics screen: grouped Linear-style system & driver readiness card,
//! network adapters table, and network recovery / refresh actions.

use gpui::{Context, Div, FontWeight, ParentElement, StatefulInteractiveElement, Styled, div, px};

use crate::assets::{ICON_ACTIVITY, ICON_GLOBE, ICON_REFRESH, ICON_SHIELD};
use crate::backend::BackendCommand;
use crate::theme::{
    FONT_MONO, bg_base, bg_well, border_well, hairline_divider, icon, primary_button,
    secondary_button, section_label, status_connected, status_connected_bg,
    status_connected_border, status_dot, status_error, status_inactive, status_warning,
    surface_card, tag_pill, text_muted, text_primary, text_secondary,
};
use crate::ui::SwiftTunnelView;

pub fn render_diagnostics(view: &SwiftTunnelView, cx: &mut Context<SwiftTunnelView>) -> Div {
    let snap = &view.snapshot;

    // ── System & Driver Readiness Card ───────────────────────────────────────
    let mut readiness_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(icon(ICON_ACTIVITY, 14.0, text_muted()))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_secondary())
                        .child("System & Driver"),
                ),
        )
        .child(hairline_divider())
        .child(kv_status_row(
            "Split-Tunnel Driver (NDISRD)",
            if snap.driver_available {
                "Available"
            } else {
                "Unavailable / Not Installed"
            },
            if snap.driver_available {
                status_connected()
            } else {
                status_error()
            },
        ))
        .child(hairline_divider())
        .child(kv_status_row(
            "Administrator Privileges",
            if snap.is_admin {
                "Elevated"
            } else {
                "Standard User (elevation required)"
            },
            if snap.is_admin {
                status_connected()
            } else {
                status_warning()
            },
        ));

    if let Some(preflight) = &snap.preflight {
        let preflight_ok = preflight.status.eq_ignore_ascii_case("ok")
            || preflight.status.eq_ignore_ascii_case("ready");
        readiness_card = readiness_card
            .child(hairline_divider())
            .child(kv_status_row(
                "Binding Preflight",
                &format!("{} — {}", preflight.status, preflight.reason),
                if preflight_ok {
                    status_connected()
                } else {
                    status_warning()
                },
            ))
            .child(hairline_divider())
            .child(kv_mono_row(
                "Route Resolution",
                format!(
                    "{}{}",
                    preflight.route_resolution_source,
                    preflight
                        .resolved_if_index
                        .map(|idx| format!(" (if_index {idx})"))
                        .unwrap_or_default()
                ),
            ))
            .child(hairline_divider())
            .child(kv_mono_row(
                "Recommended Adapter GUID",
                preflight
                    .recommended_guid
                    .clone()
                    .unwrap_or_else(|| "None".to_string()),
            ));
    } else if let Some(err) = &snap.preflight_error {
        readiness_card = readiness_card
            .child(hairline_divider())
            .child(kv_status_row("Binding Preflight", err, status_error()));
    }

    if let Some(msg) = &snap.last_recovery_message {
        readiness_card = readiness_card
            .child(hairline_divider())
            .child(kv_mono_row("Last Recovery", msg.clone()));
    }

    // ── Network Adapters Table Card ──────────────────────────────────────────
    let mut adapters_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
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
                                .child("Network Adapters"),
                        ),
                )
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(text_muted())
                        .child(format!("{} detected", snap.adapters.len())),
                ),
        )
        .child(hairline_divider())
        .child(
            // Subtle table column header row.
            div()
                .px(px(18.0))
                .py(px(8.0))
                .bg(bg_well())
                .flex()
                .items_center()
                .justify_between()
                .child(section_label("INTERFACE"))
                .child(section_label("STATUS")),
        )
        .child(hairline_divider());

    if snap.adapters.is_empty() {
        adapters_card = adapters_card.child(
            div()
                .px(px(18.0))
                .py(px(18.0))
                .text_size(px(13.0))
                .text_color(text_muted())
                .child("No network adapters reported yet. Click Refresh to probe."),
        );
    } else {
        for (idx, adapter) in snap.adapters.iter().enumerate() {
            if idx > 0 {
                adapters_card = adapters_card.child(hairline_divider());
            }
            let title = if !adapter.friendly_name.trim().is_empty() {
                adapter.friendly_name.clone()
            } else {
                adapter.description.clone()
            };

            let mut tags = div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .flex_shrink_0()
                .child(tag_pill(
                    adapter.kind.to_uppercase(),
                    text_secondary(),
                    bg_well(),
                    border_well(),
                ));

            if adapter.is_up {
                tags = tags.child(tag_pill(
                    "UP",
                    status_connected(),
                    status_connected_bg(),
                    status_connected_border(),
                ));
            } else {
                tags = tags.child(tag_pill(
                    "DOWN",
                    status_inactive(),
                    bg_well(),
                    border_well(),
                ));
            }

            if adapter.is_default_route {
                tags = tags.child(tag_pill(
                    "DEFAULT",
                    text_primary(),
                    bg_well(),
                    border_well(),
                ));
            }

            adapters_card = adapters_card.child(
                div()
                    .px(px(18.0))
                    .py(px(11.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .flex_1()
                            .min_w_0()
                            .child(status_dot(
                                if adapter.is_up {
                                    status_connected()
                                } else {
                                    status_inactive()
                                },
                                6.5,
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(1.5))
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(text_primary())
                                            .truncate()
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .font_family(FONT_MONO)
                                            .text_size(px(11.0))
                                            .text_color(text_muted())
                                            .truncate()
                                            .child(format!(
                                                "{} · if_index {}",
                                                adapter.guid, adapter.if_index
                                            )),
                                    ),
                            ),
                    )
                    .child(tags),
            );
        }
    }

    // ── Actions Bar ──────────────────────────────────────────────────────────
    let mut actions_row = div().flex().items_center().justify_end().gap(px(10.0));

    if !snap.is_admin {
        actions_row = actions_row.child(
            secondary_button("diag-elevate-btn", "Restart as Admin")
                .text_color(status_warning())
                .on_click(cx.listener(|this, _, _, _| {
                    this.backend.send(BackendCommand::RelaunchAsAdmin);
                })),
        );
    }

    if !snap.driver_available {
        actions_row = actions_row.child(
            secondary_button(
                "diag-repair-driver-btn",
                if snap.driver_repair_in_progress {
                    "Installing Driver..."
                } else {
                    "Install / Repair Driver"
                },
            )
            .on_click(cx.listener(|this, _, _, _| {
                if !this.snapshot.driver_repair_in_progress {
                    this.backend.send(BackendCommand::InstallOrRepairDriver);
                }
            })),
        );
    }

    let actions_row = actions_row
        .child(
            secondary_button("diag-refresh-btn", "Refresh")
                .child(icon(ICON_REFRESH, 13.0, text_secondary()))
                .on_click(cx.listener(|this, _, _, _| {
                    this.backend.send(BackendCommand::RefreshDiagnostics);
                })),
        )
        .child(
            primary_button(
                "diag-recover-btn",
                if snap.recovery_in_progress {
                    "Recovering..."
                } else {
                    "Recover Network State"
                },
            )
            .child(icon(ICON_SHIELD, 14.0, bg_base()))
            .on_click(cx.listener(|this, _, _, _| {
                if !this.snapshot.recovery_in_progress {
                    this.backend.send(BackendCommand::RecoverNetworkState);
                }
            })),
        );

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .w_full()
        .child(readiness_card)
        .child(adapters_card)
        .child(actions_row)
}

fn kv_status_row(label: &'static str, value: &str, color: gpui::Rgba) -> Div {
    div()
        .px(px(18.0))
        .py(px(12.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(14.0))
        .child(
            div()
                .text_size(px(13.0))
                .text_color(text_secondary())
                .child(label),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(status_dot(color, 7.0))
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(12.0))
                        .text_color(text_primary())
                        .child(value.to_string()),
                ),
        )
}

fn kv_mono_row(label: &'static str, value: String) -> Div {
    div()
        .px(px(18.0))
        .py(px(12.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(14.0))
        .child(
            div()
                .text_size(px(13.0))
                .text_color(text_secondary())
                .child(label),
        )
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(12.0))
                .text_color(text_primary())
                .child(value),
        )
}
