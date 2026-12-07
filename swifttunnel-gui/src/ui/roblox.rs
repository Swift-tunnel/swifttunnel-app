//! Roblox screen: live telemetry strip, segmented FPS cap & graphics quality controls,
//! Ultraboost switch with clear visual-downgrade disclosure, and Apply / Reset footer.

use gpui::prelude::FluentBuilder;
use gpui::{
    Context, Div, FontWeight, InteractiveElement, ParentElement, StatefulInteractiveElement,
    Styled, div, px,
};
use swifttunnel_core::structs::GraphicsQuality;

use crate::assets::ICON_GAMEPAD;
use crate::backend::BackendCommand;
use crate::theme::{
    FONT_MONO, bg_hover, bg_segment_active, bg_well, border_segment, border_subtle,
    destructive_button, hairline_divider, icon, inset_well, primary_button, secondary_button,
    status_connected, status_connected_bg, status_connected_border, status_dot, status_inactive,
    status_warning, status_warning_bg, status_warning_border, surface_card, tag_pill, text_muted,
    text_primary, text_secondary, toggle_pill,
};
use crate::ui::SwiftTunnelView;

const FPS_PRESETS: &[(u32, &str)] = &[
    (60, "60"),
    (120, "120"),
    (144, "144"),
    (240, "240"),
    (9999, "Unlimited"),
];

const GRAPHICS_LEVELS: &[(GraphicsQuality, &str)] = &[
    (GraphicsQuality::Automatic, "Auto"),
    (GraphicsQuality::Level1, "1"),
    (GraphicsQuality::Level2, "2"),
    (GraphicsQuality::Level3, "3"),
    (GraphicsQuality::Level4, "4"),
    (GraphicsQuality::Level5, "5"),
    (GraphicsQuality::Level6, "6"),
    (GraphicsQuality::Level7, "7"),
    (GraphicsQuality::Level8, "8"),
    (GraphicsQuality::Level9, "9"),
    (GraphicsQuality::Level10, "10"),
];

pub fn render_roblox(view: &SwiftTunnelView, cx: &mut Context<SwiftTunnelView>) -> Div {
    let snap = &view.snapshot;
    let draft = &view.roblox_draft;

    // ── Live Telemetry Strip ─────────────────────────────────────────────────
    let status_text = if snap.roblox_running {
        "Running"
    } else if snap.roblox_installed {
        "Idle"
    } else {
        "Not Found"
    };
    let dot_color = if snap.roblox_running {
        status_connected()
    } else {
        status_inactive()
    };

    let fps_str = if snap.roblox_running && snap.roblox_fps > 0 {
        format!("{} FPS", snap.roblox_fps)
    } else {
        "--".to_string()
    };
    let cpu_str = if snap.roblox_running {
        format!("{:.1}%", snap.roblox_cpu_pct)
    } else {
        "--".to_string()
    };
    let ram_str = if snap.roblox_running {
        format!("{:.0} MB", snap.roblox_ram_mb)
    } else {
        "--".to_string()
    };

    let telemetry = surface_card()
        .flex()
        .w_full()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .px(px(18.0))
                .py(px(14.0))
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .text_size(px(11.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_muted())
                        .child("Roblox Client"),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(status_dot(dot_color, 7.0))
                        .child(
                            div()
                                .font_family(FONT_MONO)
                                .text_size(px(14.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child(status_text),
                        ),
                ),
        )
        .child(telemetry_cell("Live FPS", fps_str))
        .child(telemetry_cell("CPU Usage", cpu_str))
        .child(telemetry_cell("Memory", ram_str));

    // ── Segmented FPS Cap Control ────────────────────────────────────────────
    let mut fps_segments = inset_well()
        .p(px(3.0))
        .flex()
        .items_center()
        .gap(px(3.0))
        .w_full();

    for &(fps_val, label) in FPS_PRESETS {
        let selected = draft.unlock_fps && draft.target_fps == fps_val;
        fps_segments = fps_segments.child(
            div()
                .id(("fps-preset", fps_val as usize))
                .flex_1()
                .h(px(32.0))
                .rounded(px(6.0))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .border_1()
                .border_color(if selected {
                    border_segment()
                } else {
                    bg_well()
                })
                .bg(if selected {
                    bg_segment_active()
                } else {
                    bg_well()
                })
                .hover(|s| {
                    s.bg(if selected {
                        bg_segment_active()
                    } else {
                        bg_hover()
                    })
                })
                .font_family(FONT_MONO)
                .text_size(px(12.0))
                .font_weight(if selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(if selected {
                    text_primary()
                } else {
                    text_secondary()
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.roblox_draft.unlock_fps = true;
                    this.roblox_draft.target_fps = fps_val;
                    this.roblox_dirty = true;
                    cx.notify();
                }))
                .child(label),
        );
    }

    // ── Segmented Graphics Quality Selector ──────────────────────────────────
    let mut quality_segments = inset_well()
        .p(px(3.0))
        .flex()
        .items_center()
        .gap(px(2.0))
        .w_full();

    for (idx, &(quality, label)) in GRAPHICS_LEVELS.iter().enumerate() {
        let selected = draft.graphics_quality == quality;
        let is_auto = quality == GraphicsQuality::Automatic;
        quality_segments = quality_segments.child(
            div()
                .id(("gfx-level", idx))
                .flex_1()
                .when(is_auto, |el| el.min_w(px(52.0)))
                .h(px(32.0))
                .rounded(px(6.0))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .border_1()
                .border_color(if selected {
                    border_segment()
                } else {
                    bg_well()
                })
                .bg(if selected {
                    bg_segment_active()
                } else {
                    bg_well()
                })
                .hover(|s| {
                    s.bg(if selected {
                        bg_segment_active()
                    } else {
                        bg_hover()
                    })
                })
                .font_family(FONT_MONO)
                .text_size(px(12.0))
                .font_weight(if selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(if selected {
                    text_primary()
                } else {
                    text_secondary()
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.roblox_draft.graphics_quality = quality;
                    this.roblox_dirty = true;
                    cx.notify();
                }))
                .child(label),
        );
    }

    // ── Unified Settings Card ────────────────────────────────────────────────
    let config_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(icon(ICON_GAMEPAD, 14.0, text_muted()))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_secondary())
                        .child("Client Configuration"),
                ),
        )
        .child(hairline_divider())
        .child(
            div()
                .p(px(18.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("FPS Cap"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child("Writes FramerateCap directly to Roblox GlobalBasicSettings XML."),
                        ),
                )
                .child(fps_segments),
        )
        .child(hairline_divider())
        .child(
            div()
                .p(px(18.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("Graphics Quality"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child("Choose Automatic or pin a fixed 1–10 engine render level."),
                        ),
                )
                .child(quality_segments),
        )
        .child(hairline_divider())
        .child(
            div()
                .p(px(18.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("Ultraboost"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child(
                                    "Applies the 12 verified zero-breakage 0.749 FFlags (D3D11, MSAA=0, Grass=0, PauseVoxelizer, CSG LOD=0), resets stale frm.cfg overrides, and pins High-Performance GPU routing.",
                                ),
                        ),
                )
                .child(
                    toggle_pill("roblox-ultraboost-toggle", draft.ultraboost).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.roblox_draft.ultraboost = !this.roblox_draft.ultraboost;
                            this.roblox_dirty = true;
                            cx.notify();
                        }),
                    ),
                ),
        )
        .child(hairline_divider())
        .child(
            div()
                .px(px(18.0))
                .py(px(14.0))
                .bg(bg_well())
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(7.0))
                        .child(status_dot(
                            if view.roblox_dirty {
                                status_warning()
                            } else {
                                status_connected()
                            },
                            6.5,
                        ))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(if view.roblox_dirty {
                                    text_primary()
                                } else {
                                    text_muted()
                                })
                                .child(if view.roblox_dirty {
                                    "Unsaved changes ready to apply"
                                } else {
                                    "Matches saved Roblox configuration"
                                }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(
                            destructive_button("roblox-reset-btn", "Reset to Default")
                                .h(px(34.0))
                                .px(px(14.0))
                                .text_size(px(12.5))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.roblox_dirty = false;
                                    this.backend.send(BackendCommand::ResetRobloxDefaults);
                                    cx.notify();
                                })),
                        )
                        .child(
                            primary_button("roblox-apply-btn", "Apply Settings")
                                .h(px(34.0))
                                .px(px(16.0))
                                .text_size(px(12.5))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let cfg = this.roblox_draft.clone();
                                    this.roblox_dirty = false;
                                    this.backend.send(BackendCommand::ApplyRobloxConfig(cfg));
                                    cx.notify();
                                })),
                        ),
                ),
        );

    // ── Native Launch, 2 MiB Large Pages & NVIDIA DRS Card ───────────────────
    let lp_badge = if snap.large_pages_active {
        tag_pill(
            "ACTIVE",
            status_connected(),
            status_connected_bg(),
            status_connected_border(),
        )
    } else if snap.large_pages_granted {
        tag_pill(
            "SIGN OUT TO ACTIVATE",
            status_warning(),
            status_warning_bg(),
            status_warning_border(),
        )
    } else if !snap.large_pages_ram_ok {
        tag_pill(
            "REQUIRES 16 GB+ RAM",
            text_muted(),
            bg_well(),
            border_subtle(),
        )
    } else {
        tag_pill("AVAILABLE", text_secondary(), bg_well(), border_subtle())
    };

    let mut native_boost_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_secondary())
                        .child("Engine & Driver Boosts"),
                )
                .child(
                    secondary_button("roblox-launch-btn", "Launch Roblox")
                        .h(px(28.0))
                        .px(px(12.0))
                        .text_size(px(12.0))
                        .on_click(cx.listener(|this, _, _, _| {
                            this.backend.send(BackendCommand::LaunchRoblox);
                        })),
                ),
        )
        .child(hairline_divider())
        .child(
            div()
                .px(px(18.0))
                .py(px(14.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .min_w_0()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(text_primary())
                                        .child("Mimalloc 2 MiB Hardware Large Pages"),
                                )
                                .child(lp_badge),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child(
                                    "Scoped strictly to RobloxPlayerBeta.exe when launched from SwiftTunnel (-50% to -67% dTLB misses, never global).",
                                ),
                        ),
                )
                .when(
                    snap.large_pages_ram_ok && !snap.large_pages_active && !snap.large_pages_granted,
                    |el| {
                        el.child(
                            secondary_button("roblox-lp-enable-btn", "Grant Privilege")
                                .h(px(30.0))
                                .px(px(12.0))
                                .text_size(px(12.0))
                                .on_click(cx.listener(|this, _, _, _| {
                                    this.backend.send(BackendCommand::EnableRobloxLargePages);
                                })),
                        )
                    },
                ),
        );

    if snap.nvidia_available {
        native_boost_card = native_boost_card.child(hairline_divider()).child(
            div()
                .px(px(18.0))
                .py(px(14.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("NVIDIA Roblox D3D11 Profile (DRS)"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child(
                                    "PreferMaxPerf, VSync Off, ThreadedOpt=Off, MaxPreRenderedFrames=2, HighPerf Filtering, Unlimited Shader Cache.",
                                ),
                        ),
                )
                .child(
                    secondary_button(
                        "roblox-nvidia-drs-btn",
                        if snap.nvidia_profile_applied {
                            "Re-apply DRS"
                        } else {
                            "Apply DRS Preset"
                        },
                    )
                    .h(px(30.0))
                    .px(px(12.0))
                    .text_size(px(12.0))
                    .on_click(cx.listener(|this, _, _, _| {
                        this.backend.send(BackendCommand::ApplyNvidiaRobloxProfile);
                    })),
                ),
        );
    }

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .w_full()
        .child(telemetry)
        .child(config_card)
        .child(native_boost_card)
}

fn telemetry_cell(label: &'static str, value: String) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .px(px(18.0))
        .py(px(14.0))
        .border_l_1()
        .border_color(border_subtle())
        .flex()
        .flex_col()
        .gap(px(5.0))
        .child(
            div()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(text_muted())
                .child(label),
        )
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(15.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(text_primary())
                .child(value),
        )
}
