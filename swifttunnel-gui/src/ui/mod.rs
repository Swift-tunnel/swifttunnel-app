//! Root GPUI view shell: custom 40px dark titlebar with native Windows controls,
//! Linear-style Login Hero, 212px navigation rail, banners, and active screen router.

pub mod connect;
pub mod diagnostics;
pub mod optimize;
pub mod roblox;
pub mod settings;

use std::time::Duration;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement, Render,
    StatefulInteractiveElement, Styled, Window, WindowControlArea, div, img, px, rgb,
};
use swifttunnel_core::structs::RobloxSettingsConfig;

use crate::assets::{
    ICON_ACTIVITY, ICON_ALERT, ICON_ARROW_RIGHT, ICON_CHECK, ICON_GAMEPAD, ICON_MINUS,
    ICON_RESTORE, ICON_SETTINGS, ICON_SLIDERS, ICON_SQUARE, ICON_X, ICON_ZAP, LOGO_PNG,
};
use crate::backend::{AuthStatus, BackendCommand, BackendHandle, BackendSnapshot, VpnStatus};
use crate::errors::RecoveryAction;
use crate::theme::{
    FONT_MONO, FONT_SANS, accent_hover, accent_primary, bg_active, bg_base, bg_card,
    bg_glass_squircle, bg_hover, bg_selected, bg_sidebar, bg_well, border_default, border_glass,
    border_hover, border_subtle, border_well, ghost_button, icon, secondary_button,
    status_connected, status_connected_bg, status_connected_border, status_dot, status_error,
    status_error_bg, status_error_border, status_inactive, status_pill, status_warning,
    status_warning_bg, status_warning_border, text_dimmed, text_muted, text_primary,
    text_secondary,
};
use crate::ui::optimize::TweakCategory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Connect,
    Roblox,
    Optimize,
    Diagnostics,
    Settings,
}

impl ActiveTab {
    const ALL: &'static [Self] = &[
        Self::Connect,
        Self::Roblox,
        Self::Optimize,
        Self::Diagnostics,
        Self::Settings,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Connect => "Connect",
            Self::Roblox => "Roblox",
            Self::Optimize => "Optimize",
            Self::Diagnostics => "Diagnostics",
            Self::Settings => "Settings",
        }
    }

    pub fn icon_path(self) -> &'static str {
        match self {
            Self::Connect => ICON_ZAP,
            Self::Roblox => ICON_GAMEPAD,
            Self::Optimize => ICON_SLIDERS,
            Self::Diagnostics => ICON_ACTIVITY,
            Self::Settings => ICON_SETTINGS,
        }
    }
}

pub struct SwiftTunnelView {
    pub backend: BackendHandle,
    pub snapshot: BackendSnapshot,
    pub active_tab: ActiveTab,
    pub offline_mode: bool,
    pub roblox_draft: RobloxSettingsConfig,
    pub roblox_dirty: bool,
    pub opt_filter: Option<TweakCategory>,
    last_revision: u64,
}

impl SwiftTunnelView {
    pub fn new(backend: BackendHandle, cx: &mut Context<Self>) -> Self {
        let snapshot = backend.snapshot();
        let last_revision = snapshot.revision;
        let roblox_draft = snapshot.roblox_config.clone();

        // Poll backend snapshot revision at 150ms intervals and only notify GPUI
        // when the backend actually published a new revision.
        let poll_backend = backend.clone();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(150))
                    .await;
                let rev = poll_backend.revision();
                let updated = this.update(cx, |view, cx| {
                    if rev != view.last_revision {
                        let next = view.backend.snapshot();
                        if !view.roblox_dirty {
                            view.roblox_draft = next.roblox_config.clone();
                        }
                        if next.auth.is_signed_in() {
                            view.offline_mode = false;
                        }
                        view.last_revision = next.revision;
                        view.snapshot = next;
                        cx.notify();
                    }
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            backend,
            snapshot,
            active_tab: ActiveTab::Connect,
            offline_mode: false,
            roblox_draft,
            roblox_dirty: false,
            opt_filter: None,
            last_revision,
        }
    }

    fn render_window_controls(&self, window: &Window) -> Div {
        let max_icon = if window.is_maximized() {
            ICON_RESTORE
        } else {
            ICON_SQUARE
        };

        div()
            .flex()
            .items_center()
            .h_full()
            .flex_shrink_0()
            .child(
                div()
                    .id("win-ctrl-min")
                    .w(px(44.0))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .window_control_area(WindowControlArea::Min)
                    .hover(|s| s.bg(bg_active()))
                    .child(icon(ICON_MINUS, 13.0, text_secondary())),
            )
            .child(
                div()
                    .id("win-ctrl-max")
                    .w(px(44.0))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .window_control_area(WindowControlArea::Max)
                    .hover(|s| s.bg(bg_active()))
                    .child(icon(max_icon, 12.0, text_secondary())),
            )
            .child(
                div()
                    .id("win-ctrl-close")
                    .w(px(46.0))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .window_control_area(WindowControlArea::Close)
                    .hover(|s| s.bg(rgb(0xdc2626)))
                    .child(icon(ICON_X, 13.0, text_secondary())),
            )
    }

    fn render_titlebar(&self, window: &Window, show_shell_chrome: bool) -> Div {
        let top_resize_clearance = if window.is_maximized() {
            px(0.0)
        } else {
            px(3.0)
        };

        if !show_shell_chrome {
            return div()
                .h(px(40.0))
                .w_full()
                .flex_shrink_0()
                .bg(bg_base())
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div().flex_1().h_full().pt(top_resize_clearance).child(
                        div()
                            .size_full()
                            .window_control_area(WindowControlArea::Drag),
                    ),
                )
                .child(self.render_window_controls(window));
        }

        let status_chip = match &self.snapshot.vpn {
            VpnStatus::Connected { region, .. } => {
                let display = self
                    .snapshot
                    .regions
                    .iter()
                    .find(|r| r.id == *region)
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| region.to_uppercase());
                status_pill(
                    format!("Connected · {display}"),
                    status_connected(),
                    status_connected(),
                    status_connected_bg(),
                    status_connected_border(),
                )
            }
            VpnStatus::Connecting(_) => status_pill(
                "Connecting",
                status_warning(),
                status_warning(),
                status_warning_bg(),
                status_warning_border(),
            ),
            VpnStatus::Disconnecting => status_pill(
                "Disconnecting",
                status_warning(),
                status_warning(),
                status_warning_bg(),
                status_warning_border(),
            ),
            VpnStatus::Error(_) => status_pill(
                "Attention",
                status_error(),
                status_error(),
                status_error_bg(),
                status_error_border(),
            ),
            VpnStatus::Disconnected => status_pill(
                "Disconnected",
                status_inactive(),
                text_secondary(),
                bg_card(),
                border_default(),
            ),
        };

        div()
            .h(px(40.0))
            .w_full()
            .flex_shrink_0()
            .bg(bg_base())
            .border_b_1()
            .border_color(border_subtle())
            .flex()
            .items_center()
            .child(
                // Left brand strip matching the 212px sidebar rail below it.
                div()
                    .w(px(212.0))
                    .h_full()
                    .flex_shrink_0()
                    .bg(bg_sidebar())
                    .border_r_1()
                    .border_color(border_subtle())
                    .pt(top_resize_clearance)
                    .child(
                        div()
                            .size_full()
                            .px(px(16.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .window_control_area(WindowControlArea::Drag)
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(9.0))
                                    .child(img(LOGO_PNG).w(px(20.0)).h(px(20.0)).rounded(px(5.0)))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(text_primary())
                                            .child("SwiftTunnel"),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(6.0))
                                    .py(px(1.5))
                                    .rounded(px(5.0))
                                    .bg(bg_well())
                                    .border_1()
                                    .border_color(border_well())
                                    .font_family(FONT_MONO)
                                    .text_size(px(9.5))
                                    .text_color(text_muted())
                                    .child("V2"),
                            ),
                    ),
            )
            .child(
                // Center draggable header bar with active section title and status pill.
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .pt(top_resize_clearance)
                    .child(
                        div()
                            .size_full()
                            .px(px(20.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .window_control_area(WindowControlArea::Drag)
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(text_secondary())
                                    .child(self.active_tab.label()),
                            )
                            .child(status_chip),
                    ),
            )
            .child(self.render_window_controls(window))
    }

    fn render_login_hero(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let awaiting = matches!(self.snapshot.auth, AuthStatus::AwaitingBrowser);
        let signing_in = matches!(self.snapshot.auth, AuthStatus::SigningIn);

        let tagline = match &self.snapshot.auth {
            AuthStatus::AwaitingBrowser => {
                "Waiting for browser authentication callback...".to_string()
            }
            AuthStatus::SigningIn => "Verifying your SwiftTunnel session...".to_string(),
            AuthStatus::Banned { reason, .. } => reason
                .clone()
                .unwrap_or_else(|| "This account is restricted from desktop access.".to_string()),
            _ => "Direct low-latency routing for Roblox".to_string(),
        };

        let mut stack = div()
            .w(px(344.0))
            .flex()
            .flex_col()
            .items_center()
            .child(
                // Dark glass squircle framing the crisp SwiftTunnel logo.
                div()
                    .w(px(64.0))
                    .h(px(64.0))
                    .rounded(px(16.0))
                    .bg(bg_glass_squircle())
                    .border_1()
                    .border_color(border_glass())
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(img(LOGO_PNG).w(px(40.0)).h(px(40.0)).rounded(px(8.0))),
            )
            .child(
                div()
                    .mt(px(20.0))
                    .text_size(px(24.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(text_primary())
                    .child("SwiftTunnel"),
            )
            .child(
                div()
                    .mt(px(6.0))
                    .text_size(px(13.5))
                    .text_color(text_secondary())
                    .child(tagline),
            );

        if let Some(banner) = &self.snapshot.error {
            stack = stack.child(
                div()
                    .mt(px(20.0))
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(status_error_bg())
                    .border_1()
                    .border_color(status_error_border())
                    .flex()
                    .items_start()
                    .gap(px(10.0))
                    .child(
                        div()
                            .pt(px(1.0))
                            .child(icon(ICON_ALERT, 15.0, status_error())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(text_primary())
                                    .child(banner.title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(text_secondary())
                                    .child(banner.detail.clone()),
                            ),
                    ),
            );
        }

        let primary_action = if awaiting {
            secondary_button("login-cancel-btn", "Cancel Browser Sign-In")
                .w_full()
                .h(px(42.0))
                .on_click(cx.listener(|this, _, _, _| {
                    this.backend.send(BackendCommand::CancelBrowserLogin);
                }))
        } else if signing_in {
            secondary_button("login-busy-btn", "Signing in...")
                .w_full()
                .h(px(42.0))
                .opacity(0.65)
        } else {
            div()
                .id("login-browser-btn")
                .w_full()
                .h(px(42.0))
                .px(px(16.0))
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
                    this.backend.send(BackendCommand::StartBrowserLogin);
                }))
                .child("Sign in with Browser")
                .child(icon(ICON_ARROW_RIGHT, 15.0, bg_base()))
        };

        stack = stack
            .child(div().mt(px(28.0)).w_full().child(primary_action))
            .child(
                // Subtle "or" horizontal divider.
                div()
                    .mt(px(18.0))
                    .mb(px(14.0))
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(12.0))
                    .child(div().flex_1().h(px(1.0)).bg(border_subtle()))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(text_muted())
                            .child("or"),
                    )
                    .child(div().flex_1().h(px(1.0)).bg(border_subtle())),
            )
            .child(
                ghost_button("login-offline-btn", "Continue to Diagnostics")
                    .w_full()
                    .h(px(36.0))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.offline_mode = true;
                        this.active_tab = ActiveTab::Diagnostics;
                        this.backend.send(BackendCommand::RefreshDiagnostics);
                        cx.notify();
                    })),
            )
            .child(
                div()
                    .mt(px(24.0))
                    .font_family(FONT_MONO)
                    .text_size(px(11.0))
                    .text_color(text_dimmed())
                    .child(format!("V2 · v{}", env!("CARGO_PKG_VERSION"))),
            );

        div()
            .size_full()
            .bg(bg_base())
            .font_family(FONT_SANS)
            .flex()
            .flex_col()
            .child(self.render_titlebar(window, false))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .pb(px(36.0))
                    .child(stack),
            )
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
        let mut nav_items = div().flex().flex_col().gap(px(3.0)).w_full().px(px(10.0));

        for &tab in ActiveTab::ALL {
            let selected = self.active_tab == tab;
            let icon_col = if selected {
                text_primary()
            } else {
                text_muted()
            };

            nav_items = nav_items.child(
                div()
                    .id(("nav-tab", tab as usize))
                    .w_full()
                    .h(px(36.0))
                    .px(px(10.0))
                    .rounded(px(8.0))
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .cursor_pointer()
                    .bg(if selected { bg_active() } else { bg_sidebar() })
                    .hover(|s| s.bg(if selected { bg_active() } else { bg_hover() }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.active_tab = tab;
                        if tab == ActiveTab::Diagnostics {
                            this.backend.send(BackendCommand::RefreshDiagnostics);
                        }
                        cx.notify();
                    }))
                    .child(
                        // Crisp thin white active accent bar inside the nav pill.
                        div().w(px(2.5)).h(px(14.0)).rounded_full().bg(if selected {
                            accent_primary()
                        } else {
                            bg_sidebar()
                        }),
                    )
                    .child(icon(tab.icon_path(), 16.0, icon_col))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(if selected {
                                text_primary()
                            } else {
                                text_secondary()
                            })
                            .child(tab.label()),
                    ),
            );
        }

        let (conn_dot_color, conn_sub) = match &self.snapshot.vpn {
            VpnStatus::Connected { .. } => (status_connected(), "Tunnel active"),
            VpnStatus::Connecting(_) => (status_warning(), "Connecting..."),
            VpnStatus::Disconnecting => (status_warning(), "Disconnecting..."),
            VpnStatus::Error(_) => (status_error(), "Needs attention"),
            VpnStatus::Disconnected => (status_inactive(), "Standby"),
        };

        let account_label = self
            .snapshot
            .auth
            .email()
            .map(ToString::to_string)
            .unwrap_or_else(|| "Offline Mode".to_string());

        let avatar_initial = account_label
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase().to_string())
            .unwrap_or_else(|| "S".to_string());

        let account_card = div()
            .id("sidebar-account-card")
            .mx(px(10.0))
            .mb(px(12.0))
            .p(px(10.0))
            .rounded(px(10.0))
            .bg(bg_card())
            .border_1()
            .border_color(border_subtle())
            .cursor_pointer()
            .hover(|s| s.bg(bg_hover()).border_color(border_hover()))
            .on_click(cx.listener(|this, _, _, cx| {
                this.active_tab = ActiveTab::Settings;
                cx.notify();
            }))
            .flex()
            .items_center()
            .gap(px(10.0))
            .child(
                div()
                    .w(px(28.0))
                    .h(px(28.0))
                    .rounded_full()
                    .flex_shrink_0()
                    .bg(bg_selected())
                    .border_1()
                    .border_color(border_hover())
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(text_primary())
                    .child(avatar_initial),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(1.5))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(text_primary())
                            .truncate()
                            .child(account_label),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(status_dot(conn_dot_color, 6.0))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(text_muted())
                                    .child(conn_sub),
                            ),
                    ),
            );

        div()
            .w(px(212.0))
            .h_full()
            .flex_shrink_0()
            .bg(bg_sidebar())
            .border_r_1()
            .border_color(border_subtle())
            .flex()
            .flex_col()
            .justify_between()
            .child(div().pt(px(14.0)).child(nav_items))
            .child(account_card)
    }

    fn render_banner(&self, cx: &mut Context<Self>) -> Option<Div> {
        if let Some(banner) = &self.snapshot.error {
            let mut actions = div().flex().items_center().gap(px(8.0)).flex_shrink_0();

            if let Some(recovery) = banner.recovery {
                actions = actions.child(
                    secondary_button("banner-recovery-btn", recovery.label())
                        .h(px(28.0))
                        .px(px(10.0))
                        .text_size(px(12.0))
                        .on_click(cx.listener(move |this, _, _, cx| match recovery {
                            RecoveryAction::OpenDiagnostics => {
                                this.active_tab = ActiveTab::Diagnostics;
                                this.backend.send(BackendCommand::RefreshDiagnostics);
                                cx.notify();
                            }
                            RecoveryAction::RecoverNetwork => {
                                this.active_tab = ActiveTab::Diagnostics;
                                this.backend.send(BackendCommand::RecoverNetworkState);
                                cx.notify();
                            }
                            RecoveryAction::RepairDriver => {
                                this.active_tab = ActiveTab::Diagnostics;
                                this.backend.send(BackendCommand::InstallOrRepairDriver);
                                cx.notify();
                            }
                            RecoveryAction::RelaunchAsAdmin => {
                                this.backend.send(BackendCommand::RelaunchAsAdmin);
                            }
                            RecoveryAction::SignIn => {
                                this.offline_mode = false;
                                this.backend.send(BackendCommand::StartBrowserLogin);
                                cx.notify();
                            }
                        })),
                );
            }

            actions = actions.child(
                ghost_button("banner-dismiss-btn", "Dismiss")
                    .h(px(28.0))
                    .px(px(10.0))
                    .text_size(px(12.0))
                    .on_click(cx.listener(|this, _, _, _| {
                        this.backend.send(BackendCommand::DismissError);
                    })),
            );

            return Some(
                div()
                    .w_full()
                    .p(px(14.0))
                    .rounded(px(10.0))
                    .bg(status_error_bg())
                    .border_1()
                    .border_color(status_error_border())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap(px(10.0))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .pt(px(2.0))
                                    .child(icon(ICON_ALERT, 16.0, status_error())),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.5))
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(text_primary())
                                            .child(banner.title.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(text_secondary())
                                            .child(banner.detail.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(text_muted())
                                            .child(banner.hint.clone()),
                                    ),
                            ),
                    )
                    .child(actions),
            );
        }

        if let Some(notice) = &self.snapshot.notice {
            return Some(
                div()
                    .w_full()
                    .px(px(14.0))
                    .py(px(10.0))
                    .rounded(px(10.0))
                    .bg(bg_card())
                    .border_1()
                    .border_color(border_default())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(9.0))
                            .child(icon(ICON_CHECK, 14.0, status_connected()))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(text_primary())
                                    .child(notice.clone()),
                            ),
                    )
                    .child(
                        ghost_button("notice-dismiss-btn", "Dismiss")
                            .h(px(26.0))
                            .px(px(10.0))
                            .text_size(px(11.5))
                            .on_click(cx.listener(|this, _, _, _| {
                                this.backend.send(BackendCommand::DismissError);
                            })),
                    ),
            );
        }

        None
    }
}

impl Render for SwiftTunnelView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.snapshot.auth.is_signed_in() && !self.offline_mode {
            return self.render_login_hero(window, cx);
        }

        let screen = match self.active_tab {
            ActiveTab::Connect => connect::render_connect(self, cx),
            ActiveTab::Roblox => roblox::render_roblox(self, cx),
            ActiveTab::Optimize => optimize::render_optimize(self, cx),
            ActiveTab::Diagnostics => diagnostics::render_diagnostics(self, cx),
            ActiveTab::Settings => settings::render_settings(self, cx),
        };

        let mut content_column = div()
            .w_full()
            .max_w(px(860.0))
            .mx_auto()
            .flex()
            .flex_col()
            .gap(px(18.0));

        if let Some(banner) = self.render_banner(cx) {
            content_column = content_column.child(banner);
        }
        content_column = content_column.child(screen);

        div()
            .size_full()
            .bg(bg_base())
            .text_color(text_primary())
            .font_family(FONT_SANS)
            .flex()
            .flex_col()
            .child(self.render_titlebar(window, true))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .flex_row()
                    .child(self.render_sidebar(cx))
                    .child(
                        div()
                            .id("main-scroll-pane")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_y_scroll()
                            .px(px(28.0))
                            .py(px(24.0))
                            .child(content_column),
                    ),
            )
    }
}
