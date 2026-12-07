//! Refined layered obsidian design system (Linear / Zed / Raycast aesthetic)
//! and reusable GPUI UI primitives with bundled Geist & Geist Mono typography.

use gpui::{
    Div, ElementId, FontWeight, InteractiveElement, ParentElement, Rgba, SharedString, Stateful,
    Styled, Svg, div, px, rgb, rgba, svg,
};

// ── Layered Obsidian Surface Palette ─────────────────────────────────────────

pub const BG_BASE: u32 = 0x09090b;
pub const BG_SIDEBAR: u32 = 0x0c0c0f;
pub const BG_CARD: u32 = 0x111116;
pub const BG_WELL: u32 = 0x0b0b0f;
pub const BG_HOVER: u32 = 0x16161d;
pub const BG_ACTIVE: u32 = 0x181820;
pub const BG_SELECTED: u32 = 0x1a1a24;
pub const BG_SEGMENT_ACTIVE: u32 = 0x1e1e28;
pub const BG_GLASS_SQUIRCLE: u32 = 0x121218;

// ── Border Palette ───────────────────────────────────────────────────────────

pub const BORDER_SUBTLE: u32 = 0x18181d;
pub const BORDER_WELL: u32 = 0x1a1a22;
pub const BORDER_DEFAULT: u32 = 0x1e1e26;
pub const BORDER_HOVER: u32 = 0x2a2a35;
pub const BORDER_GLASS: u32 = 0x23232e;
pub const BORDER_SEGMENT: u32 = 0x2d2d3b;

// ── Text Hierarchy ───────────────────────────────────────────────────────────

pub const TEXT_PRIMARY: u32 = 0xf4f4f6;
pub const TEXT_SECONDARY: u32 = 0x9a9aa6;
pub const TEXT_MUTED: u32 = 0x5e5e6c;
pub const TEXT_DIMMED: u32 = 0x3f3f4c;

// ── Primary CTA Emphasis ─────────────────────────────────────────────────────

pub const ACCENT_PRIMARY: u32 = 0xfafafa;
pub const ACCENT_HOVER: u32 = 0xe4e4e7;

// ── Tasteful Functional Status Accents ───────────────────────────────────────

pub const STATUS_CONNECTED: u32 = 0x10b981;
pub const STATUS_CONNECTED_BG: u32 = 0x10b9811a;
pub const STATUS_CONNECTED_BORDER: u32 = 0x10b98147;

pub const STATUS_WARNING: u32 = 0xf59e0b;
pub const STATUS_WARNING_BG: u32 = 0xf59e0b1a;
pub const STATUS_WARNING_BORDER: u32 = 0xf59e0b47;

pub const STATUS_ERROR: u32 = 0xef4444;
pub const STATUS_ERROR_BG: u32 = 0xef44441a;
pub const STATUS_ERROR_BG_HOVER: u32 = 0xef444429;
pub const STATUS_ERROR_BORDER: u32 = 0xef444447;

pub const STATUS_INACTIVE: u32 = 0x525252;

// ── Latency Ramp ─────────────────────────────────────────────────────────────

pub const LATENCY_EXCELLENT: u32 = 0x22c55e;
pub const LATENCY_GOOD: u32 = 0x84cc16;
pub const LATENCY_FAIR: u32 = 0xeab308;
pub const LATENCY_POOR: u32 = 0xf97316;
pub const LATENCY_BAD: u32 = 0xef4444;

// ── Bundled Typography ───────────────────────────────────────────────────────

pub const FONT_SANS: &str = "Geist";
pub const FONT_MONO: &str = "Geist Mono";

/// Latency classification tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatencyTier {
    Excellent,
    Good,
    Fair,
    Poor,
    Bad,
    Unknown,
}

impl LatencyTier {
    pub fn from_ms(ms: Option<u32>) -> Self {
        match ms {
            None => Self::Unknown,
            Some(v) if v < 40 => Self::Excellent,
            Some(v) if v < 80 => Self::Good,
            Some(v) if v < 120 => Self::Fair,
            Some(v) if v < 180 => Self::Poor,
            Some(_) => Self::Bad,
        }
    }

    pub fn color_hex(self) -> u32 {
        match self {
            Self::Excellent => LATENCY_EXCELLENT,
            Self::Good => LATENCY_GOOD,
            Self::Fair => LATENCY_FAIR,
            Self::Poor => LATENCY_POOR,
            Self::Bad => LATENCY_BAD,
            Self::Unknown => STATUS_INACTIVE,
        }
    }

    pub fn color(self) -> Rgba {
        rgb(self.color_hex())
    }
}

pub fn latency_color(ms: Option<u32>) -> Rgba {
    LatencyTier::from_ms(ms).color()
}

pub fn bg_base() -> Rgba {
    rgb(BG_BASE)
}

pub fn bg_sidebar() -> Rgba {
    rgb(BG_SIDEBAR)
}

pub fn bg_card() -> Rgba {
    rgb(BG_CARD)
}

pub fn bg_well() -> Rgba {
    rgb(BG_WELL)
}

pub fn bg_hover() -> Rgba {
    rgb(BG_HOVER)
}

pub fn bg_active() -> Rgba {
    rgb(BG_ACTIVE)
}

pub fn bg_selected() -> Rgba {
    rgb(BG_SELECTED)
}

pub fn bg_segment_active() -> Rgba {
    rgb(BG_SEGMENT_ACTIVE)
}

pub fn bg_glass_squircle() -> Rgba {
    rgb(BG_GLASS_SQUIRCLE)
}

pub fn border_subtle() -> Rgba {
    rgb(BORDER_SUBTLE)
}

pub fn border_well() -> Rgba {
    rgb(BORDER_WELL)
}

pub fn border_default() -> Rgba {
    rgb(BORDER_DEFAULT)
}

pub fn border_hover() -> Rgba {
    rgb(BORDER_HOVER)
}

pub fn border_glass() -> Rgba {
    rgb(BORDER_GLASS)
}

pub fn border_segment() -> Rgba {
    rgb(BORDER_SEGMENT)
}

pub fn text_primary() -> Rgba {
    rgb(TEXT_PRIMARY)
}

pub fn text_secondary() -> Rgba {
    rgb(TEXT_SECONDARY)
}

pub fn text_muted() -> Rgba {
    rgb(TEXT_MUTED)
}

pub fn text_dimmed() -> Rgba {
    rgb(TEXT_DIMMED)
}

pub fn accent_primary() -> Rgba {
    rgb(ACCENT_PRIMARY)
}

pub fn accent_hover() -> Rgba {
    rgb(ACCENT_HOVER)
}

pub fn status_connected() -> Rgba {
    rgb(STATUS_CONNECTED)
}

pub fn status_connected_bg() -> Rgba {
    rgba(STATUS_CONNECTED_BG)
}

pub fn status_connected_border() -> Rgba {
    rgba(STATUS_CONNECTED_BORDER)
}

pub fn status_warning() -> Rgba {
    rgb(STATUS_WARNING)
}

pub fn status_warning_bg() -> Rgba {
    rgba(STATUS_WARNING_BG)
}

pub fn status_warning_border() -> Rgba {
    rgba(STATUS_WARNING_BORDER)
}

pub fn status_error() -> Rgba {
    rgb(STATUS_ERROR)
}

pub fn status_error_bg() -> Rgba {
    rgba(STATUS_ERROR_BG)
}

pub fn status_error_bg_hover() -> Rgba {
    rgba(STATUS_ERROR_BG_HOVER)
}

pub fn status_error_border() -> Rgba {
    rgba(STATUS_ERROR_BORDER)
}

pub fn status_inactive() -> Rgba {
    rgb(STATUS_INACTIVE)
}

// ── Reusable Primitives ──────────────────────────────────────────────────────

/// Crisp monochrome SVG icon tinted by `color`.
pub fn icon(path: &'static str, size_px: f32, color: Rgba) -> Svg {
    svg()
        .path(path)
        .w(px(size_px))
        .h(px(size_px))
        .flex_shrink_0()
        .text_color(color)
}

/// Elevated obsidian card: `#111116` surface, 1px `#1E1E26` border, 12px radius.
pub fn surface_card() -> Div {
    div()
        .bg(bg_card())
        .border_1()
        .border_color(border_default())
        .rounded(px(12.0))
        .overflow_hidden()
}

/// Inset dark well / segmented track: `#0B0B0F` surface, 1px `#1A1A22` hairline.
pub fn inset_well() -> Div {
    div()
        .bg(bg_well())
        .border_1()
        .border_color(border_well())
        .rounded(px(8.0))
}

/// Full-width 1px `#18181D` hairline divider.
pub fn hairline_divider() -> Div {
    div().w_full().h(px(1.0)).bg(border_subtle())
}

/// Refined section header label (`11px`, muted, medium weight).
pub fn section_label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(text_muted())
        .child(text.into())
}

/// Circular status dot.
pub fn status_dot(color: Rgba, size_px: f32) -> Div {
    div()
        .w(px(size_px))
        .h(px(size_px))
        .rounded_full()
        .bg(color)
        .flex_shrink_0()
}

/// Subtle tinted status pill with leading dot.
pub fn status_pill(
    label: impl Into<SharedString>,
    dot_col: Rgba,
    text_col: Rgba,
    fill_col: Rgba,
    border_col: Rgba,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .px(px(10.0))
        .py(px(4.0))
        .rounded_full()
        .bg(fill_col)
        .border_1()
        .border_color(border_col)
        .child(status_dot(dot_col, 6.0))
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(10.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(text_col)
                .child(label.into()),
        )
}

/// Primary CTA button: crisp `#FAFAFA` fill, `#09090B` bold text, 8px radius.
pub fn primary_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.0))
        .px(px(16.0))
        .h(px(36.0))
        .rounded(px(8.0))
        .bg(accent_primary())
        .text_color(bg_base())
        .text_size(px(13.0))
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .hover(|s| s.bg(accent_hover()))
        .child(label.into())
}

/// Secondary button: subtle dark elevated surface with 1px `#1E1E26` border.
pub fn secondary_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .px(px(13.0))
        .h(px(34.0))
        .rounded(px(8.0))
        .bg(bg_active())
        .border_1()
        .border_color(border_default())
        .text_color(text_primary())
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .hover(|s| s.bg(bg_selected()).border_color(border_hover()))
        .child(label.into())
}

/// Quiet ghost button for low-emphasis actions.
pub fn ghost_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .px(px(12.0))
        .h(px(34.0))
        .rounded(px(8.0))
        .text_color(text_secondary())
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .hover(|s| s.bg(bg_hover()).text_color(text_primary()))
        .child(label.into())
}

/// Destructive button: soft red fill `rgba(239,68,68,0.10)`, border `rgba(239,68,68,0.28)`, `#EF4444` text.
pub fn destructive_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.0))
        .px(px(15.0))
        .h(px(36.0))
        .rounded(px(8.0))
        .bg(status_error_bg())
        .border_1()
        .border_color(status_error_border())
        .text_color(status_error())
        .text_size(px(13.0))
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .hover(|s| s.bg(status_error_bg_hover()).border_color(status_error()))
        .child(label.into())
}

/// Crisp iOS / Linear pill toggle switch: `36×20px` track, `16×16px` white thumb.
pub fn toggle_pill(id: impl Into<ElementId>, active: bool) -> Stateful<Div> {
    let track_bg = if active {
        status_connected()
    } else {
        rgb(0x22222c)
    };
    let track_border = if active {
        status_connected()
    } else {
        border_hover()
    };

    div()
        .id(id)
        .flex()
        .items_center()
        .flex_shrink_0()
        .w(px(36.0))
        .h(px(20.0))
        .px(px(2.0))
        .rounded_full()
        .bg(track_bg)
        .border_1()
        .border_color(track_border)
        .cursor_pointer()
        .when(active, |el| el.justify_end())
        .when(!active, |el| el.justify_start())
        .child(
            div()
                .w(px(16.0))
                .h(px(16.0))
                .rounded_full()
                .bg(accent_primary()),
        )
}

/// Latency pill badge: colored dot + tabular `Geist Mono` `## ms`.
pub fn latency_badge(ms: Option<u32>) -> Div {
    let label = match ms {
        Some(v) => format!("{v} ms"),
        None => "--".to_string(),
    };
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .px(px(8.0))
        .py(px(3.0))
        .rounded_full()
        .bg(bg_well())
        .border_1()
        .border_color(border_well())
        .child(status_dot(latency_color(ms), 6.0))
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if ms.is_some() {
                    text_primary()
                } else {
                    text_muted()
                })
                .child(label),
        )
}

/// Small metadata pill (`ADMIN`, `REBOOT`, `DEFAULT`, etc.).
pub fn tag_pill(
    label: impl Into<SharedString>,
    text_col: Rgba,
    fill_col: Rgba,
    border_col: Rgba,
) -> Div {
    div()
        .px(px(6.0))
        .py(px(2.0))
        .rounded(px(5.0))
        .bg(fill_col)
        .border_1()
        .border_color(border_col)
        .text_size(px(9.5))
        .font_weight(FontWeight::MEDIUM)
        .font_family(FONT_MONO)
        .text_color(text_col)
        .child(label.into())
}

/// Format bytes/sec cleanly in monospace units.
pub fn format_rate_bps(bytes_per_sec: u64) -> String {
    if bytes_per_sec < 1024 {
        format!("{bytes_per_sec} B/s")
    } else if bytes_per_sec < 1024 * 1024 {
        format!("{:.1} KB/s", bytes_per_sec as f64 / 1024.0)
    } else {
        format!("{:.2} MB/s", bytes_per_sec as f64 / (1024.0 * 1024.0))
    }
}

/// Helper trait so `when` works cleanly on `Stateful<Div>`.
trait ConditionalStyle: Sized {
    fn when(self, condition: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if condition { f(self) } else { self }
    }
}

impl ConditionalStyle for Stateful<Div> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_tier_boundaries_match_design_spec() {
        assert_eq!(LatencyTier::from_ms(None), LatencyTier::Unknown);
        assert_eq!(LatencyTier::from_ms(Some(0)), LatencyTier::Excellent);
        assert_eq!(LatencyTier::from_ms(Some(39)), LatencyTier::Excellent);
        assert_eq!(LatencyTier::from_ms(Some(40)), LatencyTier::Good);
        assert_eq!(LatencyTier::from_ms(Some(79)), LatencyTier::Good);
        assert_eq!(LatencyTier::from_ms(Some(80)), LatencyTier::Fair);
        assert_eq!(LatencyTier::from_ms(Some(119)), LatencyTier::Fair);
        assert_eq!(LatencyTier::from_ms(Some(120)), LatencyTier::Poor);
        assert_eq!(LatencyTier::from_ms(Some(179)), LatencyTier::Poor);
        assert_eq!(LatencyTier::from_ms(Some(180)), LatencyTier::Bad);
        assert_eq!(LatencyTier::from_ms(Some(420)), LatencyTier::Bad);
    }

    #[test]
    fn latency_colors_match_palette_hex() {
        assert_eq!(LatencyTier::Excellent.color_hex(), 0x22c55e);
        assert_eq!(LatencyTier::Good.color_hex(), 0x84cc16);
        assert_eq!(LatencyTier::Fair.color_hex(), 0xeab308);
        assert_eq!(LatencyTier::Poor.color_hex(), 0xf97316);
        assert_eq!(LatencyTier::Bad.color_hex(), 0xef4444);
        assert_eq!(LatencyTier::Unknown.color_hex(), 0x525252);
    }

    #[test]
    fn format_rate_handles_bytes_kb_and_mb() {
        assert_eq!(format_rate_bps(0), "0 B/s");
        assert_eq!(format_rate_bps(512), "512 B/s");
        assert_eq!(format_rate_bps(2048), "2.0 KB/s");
        assert_eq!(format_rate_bps(2 * 1024 * 1024), "2.00 MB/s");
    }
}
