//! Windows Optimize screen wired directly to `swifttunnel_core::optimizations`.
//!
//! Displays vetted non-retired tweaks returned by `supported_tweaks()`, with
//! sleek category filter pills, minimal `ADMIN` / `REBOOT` badges only when
//! required, crisp pill toggles, and a Revert All action.

use gpui::prelude::FluentBuilder;
use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};
use swifttunnel_core::optimizations::supported_tweaks;

use crate::backend::BackendCommand;
use crate::theme::{
    FONT_MONO, bg_active, bg_card, bg_hover, bg_segment_active, bg_well, border_default,
    border_hover, border_segment, border_well, ghost_button, hairline_divider, secondary_button,
    status_connected, status_connected_bg, status_connected_border, status_error, status_error_bg,
    status_warning, status_warning_bg, status_warning_border, surface_card, tag_pill, text_muted,
    text_primary, text_secondary, toggle_pill,
};
use crate::ui::SwiftTunnelView;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TweakCategory {
    Performance,
    Network,
    Input,
    Advanced,
}

impl TweakCategory {
    pub const ALL: &'static [Self] = &[
        Self::Performance,
        Self::Network,
        Self::Input,
        Self::Advanced,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Performance => "Performance",
            Self::Network => "Network",
            Self::Input => "Input & Focus",
            Self::Advanced => "Advanced",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TweakMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub category: TweakCategory,
}

/// Curated catalog matching every active tweak in `swifttunnel-core`.
pub const TWEAK_CATALOG: &[TweakMeta] = &[
    TweakMeta {
        id: "windowed_games_optimizations_enable",
        title: "Windowed Games Optimizations",
        description: "Enables lower-latency DXGI flip presentation for borderless windows.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "game_bar_dvr_disable",
        title: "Disable Game Bar & DVR Capture",
        description: "Turns off background Xbox Game DVR recording hooks that hurt frame pacing.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "game_mode_enable",
        title: "Enable Windows Game Mode",
        description: "Prioritizes active game threads and suppresses background update restarts.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "hags_enable",
        title: "Enable Hardware GPU Scheduling",
        description: "Enables HAGS (HwSchMode=2) so the GPU manages its own frame queue.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "foreground_boost_priority",
        title: "Foreground Scheduling Boost (0x26)",
        description: "Short, variable quantums with high foreground boost for smoother 1% / 0.1% lows.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "graphics_perf_svc_disable",
        title: "Disable GraphicsPerfSvc ETW Monitor",
        description: "Stops per-frame DxgKrnl/DXGI/Dwm-Core ETW tracing to cut DPC and frame jitter.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "sysmain_pause",
        title: "Disable SysMain (Superfetch)",
        description: "Stops background disk pre-caching bursts that cause frame-time spikes.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "diagtrack_disable",
        title: "Disable DiagTrack Service",
        description: "Stops Connected User Experiences and Telemetry background service bursts.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "power_throttling_disable",
        title: "Disable Power Throttling",
        description: "Prevents Windows EcoQoS from downclocking active game and helper threads.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "core_parking_disable",
        title: "Disable CPU Core Parking",
        description: "Keeps AC processor cores unparked to cut stutters (auto-skipped on dual-CCD X3D).",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "background_apps_disable",
        title: "Disable Background UWP Apps",
        description: "Stops Microsoft Store apps from waking up and consuming CPU mid-match.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "global_timer_resolution_default",
        title: "Native Per-Process Timer Resolution",
        description: "Sets GlobalTimerResolutionRequests=0 so Windows 11 avoids global 0.5ms timer overhead.",
        category: TweakCategory::Performance,
    },
    TweakMeta {
        id: "afd_fast_datagram_buffers",
        title: "AFD 64 KB Fast Datagram Buffers",
        description: "Raises Winsock AFD fast-send and fast-receive thresholds to 64 KB for UDP bursts.",
        category: TweakCategory::Network,
    },
    TweakMeta {
        id: "mouse_acceleration_disable",
        title: "Disable Mouse Acceleration",
        description: "Sets linear 1:1 pointer response (Enhance Pointer Precision off).",
        category: TweakCategory::Input,
    },
    TweakMeta {
        id: "sticky_keys_disable",
        title: "Disable Sticky / Filter Keys Popups",
        description: "Prevents 5x Shift accessibility dialogs from minimizing games.",
        category: TweakCategory::Input,
    },
    TweakMeta {
        id: "windows_key_disable",
        title: "Disable Windows Key",
        description: "Remaps left/right Win keys so accidental presses never alt-tab out of games.",
        category: TweakCategory::Input,
    },
    TweakMeta {
        id: "notifications_disable",
        title: "Disable Toast Notifications",
        description: "Suppresses desktop toast popups and alert sounds while gaming.",
        category: TweakCategory::Input,
    },
    TweakMeta {
        id: "vbs_disable",
        title: "Disable VBS & Memory Integrity",
        description: "5-10% CPU-bound FPS gain; disables kernel Memory Integrity protection.",
        category: TweakCategory::Advanced,
    },
];

pub fn lookup_tweak_meta(id: &str) -> Option<&'static TweakMeta> {
    TWEAK_CATALOG.iter().find(|entry| entry.id == id)
}

pub fn render_optimize(view: &SwiftTunnelView, cx: &mut Context<SwiftTunnelView>) -> Div {
    let snap = &view.snapshot;
    let tweaks = supported_tweaks();
    let active_count = snap.active_optimizations.len();

    // ── Header Row with Active-Count Pill + Revert All Ghost Button ──────────
    let active_pill = if active_count > 0 {
        tag_pill(
            format!("{active_count} active"),
            status_connected(),
            status_connected_bg(),
            status_connected_border(),
        )
    } else {
        tag_pill("0 active", text_muted(), bg_well(), border_well())
    };

    let header = div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div()
                        .text_size(px(18.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(text_primary())
                        .child("Windows Optimizations"),
                )
                .child(active_pill),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .when(!snap.is_admin, |el| {
                    el.child(
                        secondary_button("opt-elevate-btn", "Restart as Admin")
                            .h(px(32.0))
                            .px(px(12.0))
                            .text_color(status_warning())
                            .on_click(cx.listener(|this, _, _, _| {
                                this.backend.send(BackendCommand::RelaunchAsAdmin);
                            })),
                    )
                })
                .child(
                    secondary_button("opt-apply-recommended-btn", "Apply Recommended (15)")
                        .h(px(32.0))
                        .px(px(12.0))
                        .on_click(cx.listener(|this, _, _, _| {
                            if this.snapshot.busy_optimization.is_none() {
                                this.backend
                                    .send(BackendCommand::ApplyRecommendedOptimizations);
                            }
                        })),
                )
                .child(
                    ghost_button("opt-revert-all-btn", "Revert All")
                        .h(px(32.0))
                        .px(px(12.0))
                        .text_color(if active_count > 0 {
                            status_error()
                        } else {
                            text_muted()
                        })
                        .hover(|s| s.bg(status_error_bg()).text_color(status_error()))
                        .on_click(cx.listener(|this, _, _, _| {
                            this.backend.send(BackendCommand::RevertAllOptimizations);
                        })),
                ),
        );

    // ── Horizontal Category Filter Pills ─────────────────────────────────────
    let mut filter_row = div().flex().flex_wrap().items_center().gap(px(6.0));
    let all_selected = view.opt_filter.is_none();
    filter_row = filter_row.child(filter_pill(
        "opt-filter-all",
        format!("All ({})", tweaks.len()),
        all_selected,
        cx.listener(|this, _, _, cx| {
            this.opt_filter = None;
            cx.notify();
        }),
    ));

    for (idx, &cat) in TweakCategory::ALL.iter().enumerate() {
        let selected = view.opt_filter == Some(cat);
        filter_row = filter_row.child(filter_pill(
            ("opt-filter-cat", idx),
            cat.label().to_string(),
            selected,
            cx.listener(move |this, _, _, cx| {
                this.opt_filter = Some(cat);
                cx.notify();
            }),
        ));
    }

    // ── Grouped Tweaks List Card ─────────────────────────────────────────────
    let mut rows = surface_card().flex().flex_col();
    let mut first = true;

    for (idx, spec) in tweaks.into_iter().enumerate() {
        let Some(meta) = lookup_tweak_meta(spec.id) else {
            continue;
        };
        if let Some(filter) = view.opt_filter
            && meta.category != filter
        {
            continue;
        }

        let is_active = snap.active_optimizations.iter().any(|id| id == spec.id);
        let is_busy = snap.busy_optimization.as_deref() == Some(spec.id)
            || snap.busy_optimization.as_deref() == Some("__all__");
        let tweak_id = spec.id.to_string();

        if !first {
            rows = rows.child(hairline_divider());
        }
        first = false;

        let mut title_line = div().flex().items_center().gap(px(7.0)).child(
            div()
                .text_size(px(13.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(text_primary())
                .child(meta.title),
        );

        if spec.requires_admin {
            title_line = title_line.child(tag_pill(
                "ADMIN",
                text_secondary(),
                bg_well(),
                border_well(),
            ));
        }
        if spec.requires_reboot {
            title_line = title_line.child(tag_pill(
                "REBOOT",
                status_warning(),
                status_warning_bg(),
                status_warning_border(),
            ));
        }

        let row = div()
            .id(("tweak-row", idx))
            .px(px(18.0))
            .py(px(12.0))
            .bg(bg_card())
            .hover(|s| s.bg(bg_hover()))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.5))
                    .flex_1()
                    .min_w_0()
                    .child(title_line)
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(text_muted())
                            .truncate()
                            .child(meta.description),
                    ),
            )
            .child(if is_busy {
                div()
                    .w(px(36.0))
                    .flex()
                    .justify_center()
                    .font_family(FONT_MONO)
                    .text_size(px(11.0))
                    .text_color(text_muted())
                    .child("...")
                    .into_any_element()
            } else {
                toggle_pill(("tweak-toggle", idx), is_active)
                    .on_click(cx.listener(move |this, _, _, _| {
                        if is_active {
                            this.backend
                                .send(BackendCommand::RevertOptimization(tweak_id.clone()));
                        } else {
                            this.backend
                                .send(BackendCommand::ApplyOptimization(tweak_id.clone()));
                        }
                    }))
                    .into_any_element()
            });

        rows = rows.child(row);
    }

    div()
        .flex()
        .flex_col()
        .gap(px(14.0))
        .w_full()
        .child(header)
        .child(filter_row)
        .child(rows)
}

fn filter_pill(
    id: impl Into<gpui::ElementId>,
    label: String,
    selected: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .px(px(12.0))
        .h(px(30.0))
        .rounded_full()
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .border_1()
        .border_color(if selected {
            border_segment()
        } else {
            border_default()
        })
        .bg(if selected {
            bg_segment_active()
        } else {
            bg_card()
        })
        .hover(|s| {
            s.bg(if selected {
                bg_segment_active()
            } else {
                bg_active()
            })
            .border_color(border_hover())
        })
        .text_size(px(12.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(if selected {
            text_primary()
        } else {
            text_secondary()
        })
        .on_click(on_click)
        .child(label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_supported_core_tweak_has_display_metadata() {
        let core_tweaks = supported_tweaks();
        assert!(
            !core_tweaks.is_empty(),
            "swifttunnel-core should expose supported tweaks"
        );
        for spec in &core_tweaks {
            let meta = lookup_tweak_meta(spec.id)
                .unwrap_or_else(|| panic!("Missing UI metadata for core tweak '{}'", spec.id));
            assert!(!meta.title.trim().is_empty());
            assert!(!meta.description.trim().is_empty());
        }
    }

    #[test]
    fn tweak_catalog_has_no_duplicate_or_orphan_entries() {
        let core_ids: HashSet<&str> = supported_tweaks().into_iter().map(|t| t.id).collect();
        let mut seen = HashSet::new();
        for meta in TWEAK_CATALOG {
            assert!(
                seen.insert(meta.id),
                "Duplicate TWEAK_CATALOG entry '{}'",
                meta.id
            );
            assert!(
                core_ids.contains(meta.id),
                "Orphan TWEAK_CATALOG entry '{}' is not in core supported_tweaks()",
                meta.id
            );
        }
    }
}
