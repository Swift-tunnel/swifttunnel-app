//! Settings screen: grouped Linear-style cards for general preferences,
//! segmented adapter binding strategy, account management, and danger zone.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};
use swifttunnel_core::settings::AdapterBindingMode;
use swifttunnel_core::vpn::{manual_adapter_label, manual_adapter_unusable_reason};

use crate::assets::{ICON_ALERT, ICON_LOG_OUT, ICON_SETTINGS, ICON_SHIELD};
use crate::backend::{AuthStatus, BackendCommand};
use crate::theme::{
    FONT_MONO, bg_hover, bg_segment_active, bg_selected, bg_well, border_default, border_hover,
    border_segment, destructive_button, hairline_divider, icon, inset_well, primary_button,
    secondary_button, section_label, status_connected, status_connected_bg,
    status_connected_border, status_error, status_error_bg, status_error_border, surface_card,
    tag_pill, text_muted, text_primary, text_secondary, toggle_pill,
};
use crate::ui::SwiftTunnelView;

pub fn render_settings(view: &SwiftTunnelView, cx: &mut Context<SwiftTunnelView>) -> Div {
    let snap = &view.snapshot;

    // ── General Card ─────────────────────────────────────────────────────────
    let general_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(icon(ICON_SETTINGS, 14.0, text_muted()))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(text_secondary())
                        .child("General"),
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
                .gap(px(14.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.5))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("Start with Windows"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child(
                                    "Launch SwiftTunnel automatically when you sign into Windows.",
                                ),
                        ),
                )
                .child(
                    toggle_pill("settings-autostart-toggle", snap.run_on_startup).on_click(
                        cx.listener(|this, _, _, _| {
                            let next = !this.snapshot.run_on_startup;
                            this.backend.send(BackendCommand::SetStartWithWindows(next));
                        }),
                    ),
                ),
        )
        .child(hairline_divider())
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(text_secondary())
                        .child("Application Version"),
                )
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(12.0))
                        .text_color(text_primary())
                        .child(format!("V2 (v{}) · Native GPUI", env!("CARGO_PKG_VERSION"))),
                ),
        );

    // ── Network Binding Mode Card ────────────────────────────────────────────
    let is_smart = snap.adapter_binding_mode == AdapterBindingMode::SmartAuto;
    let is_manual = snap.adapter_binding_mode == AdapterBindingMode::Manual;

    let mode_segmented = inset_well()
        .p(px(3.0))
        .flex()
        .items_center()
        .gap(px(3.0))
        .child(segment_option(
            "binding-mode-smart",
            "Smart Auto",
            is_smart,
            cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::SetAdapterBindingMode(
                    AdapterBindingMode::SmartAuto,
                ));
            }),
        ))
        .child(segment_option(
            "binding-mode-manual",
            "Manual",
            is_manual,
            cx.listener(|this, _, _, _| {
                this.backend.send(BackendCommand::SetAdapterBindingMode(
                    AdapterBindingMode::Manual,
                ));
            }),
        ));

    let mut binding_card = surface_card()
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
                        .child("Adapter Binding"),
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
                .gap(px(14.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.5))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("Physical Adapter Strategy"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_secondary())
                                .child(
                                    "Smart Auto tracks the active default route; Manual pins a chosen NIC.",
                                ),
                        ),
                )
                .child(mode_segmented),
        );

    if is_manual {
        let usable_adapters: Vec<_> = snap
            .adapters
            .iter()
            .filter(|a| manual_adapter_unusable_reason(a).is_none())
            .collect();

        let mut adapter_chips = div().flex().flex_wrap().gap(px(8.0));
        let none_selected = snap.preferred_physical_adapter_guid.is_none();
        adapter_chips = adapter_chips.child(adapter_chip(
            "adapter-pick-auto",
            "Auto-detect".to_string(),
            none_selected,
            cx.listener(|this, _, _, _| {
                this.backend
                    .send(BackendCommand::SetPreferredAdapterGuid(None));
            }),
        ));

        for (idx, adapter) in usable_adapters.iter().enumerate() {
            let guid = adapter.guid.clone();
            let selected = snap
                .preferred_physical_adapter_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(&guid));
            let label = manual_adapter_label(adapter).to_string();
            adapter_chips = adapter_chips.child(adapter_chip(
                ("adapter-pick", idx),
                label,
                selected,
                cx.listener(move |this, _, _, _| {
                    this.backend
                        .send(BackendCommand::SetPreferredAdapterGuid(Some(guid.clone())));
                }),
            ));
        }

        binding_card = binding_card.child(hairline_divider()).child(
            div()
                .px(px(18.0))
                .py(px(14.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(section_label("PREFERRED PHYSICAL ADAPTER"))
                .child(adapter_chips),
        );
    }

    // ── Account Card ─────────────────────────────────────────────────────────
    let (account_email, account_badge, account_action) = match &snap.auth {
        AuthStatus::SignedIn {
            email, is_tester, ..
        } => (
            email.clone(),
            if *is_tester {
                Some((
                    "TESTER",
                    status_connected(),
                    status_connected_bg(),
                    status_connected_border(),
                ))
            } else {
                Some((
                    "ACTIVE",
                    status_connected(),
                    status_connected_bg(),
                    status_connected_border(),
                ))
            },
            secondary_button("settings-signout-btn", "Sign Out")
                .child(icon(ICON_LOG_OUT, 13.0, text_secondary()))
                .on_click(cx.listener(|this, _, _, _| {
                    this.offline_mode = false;
                    this.backend.send(BackendCommand::SignOut);
                }))
                .into_any_element(),
        ),
        AuthStatus::Banned { email, .. } => (
            email.clone(),
            Some((
                "RESTRICTED",
                status_error(),
                status_error_bg(),
                status_error_border(),
            )),
            secondary_button("settings-signout-btn", "Sign Out")
                .child(icon(ICON_LOG_OUT, 13.0, text_secondary()))
                .on_click(cx.listener(|this, _, _, _| {
                    this.offline_mode = false;
                    this.backend.send(BackendCommand::SignOut);
                }))
                .into_any_element(),
        ),
        _ => (
            "Offline diagnostics session".to_string(),
            None,
            primary_button("settings-signin-btn", "Sign in with Browser")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.offline_mode = false;
                    this.backend.send(BackendCommand::StartBrowserLogin);
                    cx.notify();
                }))
                .into_any_element(),
        ),
    };

    let avatar_initial = account_email
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "S".to_string());

    let mut account_info = div()
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(
            div()
                .w(px(34.0))
                .h(px(34.0))
                .rounded_full()
                .bg(bg_selected())
                .border_1()
                .border_color(border_hover())
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(text_primary())
                .child(avatar_initial),
        )
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(13.0))
                .text_color(text_primary())
                .child(account_email),
        );
    if let Some((badge, col, fill, border)) = account_badge {
        account_info = account_info.child(tag_pill(badge, col, fill, border));
    }

    let account_card = surface_card()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .child(section_label("ACCOUNT")),
        )
        .child(hairline_divider())
        .child(
            div()
                .px(px(18.0))
                .py(px(14.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(14.0))
                .child(account_info)
                .child(account_action),
        );

    // ── Danger Zone ──────────────────────────────────────────────────────────
    let danger_card = surface_card()
        .border_color(status_error_border())
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(18.0))
                .py(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(icon(ICON_ALERT, 14.0, status_error()))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(status_error())
                        .child("Danger Zone"),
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
                .gap(px(14.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.5))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(text_primary())
                                .child("Reset Settings"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(text_muted())
                                .child(
                                    "Restores region, routing flags, adapter binding, and Roblox settings to defaults.",
                                ),
                        ),
                )
                .child(
                    destructive_button("settings-reset-btn", "Reset Settings")
                        .h(px(34.0))
                        .on_click(cx.listener(|this, _, _, _| {
                            this.roblox_dirty = false;
                            this.backend.send(BackendCommand::ResetSettings);
                        })),
                ),
        );

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .w_full()
        .child(general_card)
        .child(binding_card)
        .child(account_card)
        .child(danger_card)
}

fn segment_option(
    id: &'static str,
    label: &'static str,
    selected: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .px(px(12.0))
        .h(px(28.0))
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

fn adapter_chip(
    id: impl Into<gpui::ElementId>,
    label: String,
    selected: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .px(px(12.0))
        .h(px(32.0))
        .rounded(px(8.0))
        .flex()
        .items_center()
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
            bg_well()
        })
        .hover(|s| s.bg(bg_hover()).border_color(border_hover()))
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
