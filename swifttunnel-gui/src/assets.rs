//! Embedded static assets (`AssetSource`) and bundled Geist / Geist Mono fonts.
//!
//! All raster logos, crisp Lucide-style monochrome SVGs, and TrueType font files
//! are compiled directly into the executable so the desktop binary is 100%
//! self-contained with zero runtime asset path lookups.

use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};

pub const LOGO_PNG: &str = "icons/logo.png";

pub const ICON_ZAP: &str = "icons/zap.svg";
pub const ICON_GAMEPAD: &str = "icons/gamepad.svg";
pub const ICON_SLIDERS: &str = "icons/sliders.svg";
pub const ICON_ACTIVITY: &str = "icons/activity.svg";
pub const ICON_SETTINGS: &str = "icons/settings.svg";
pub const ICON_GLOBE: &str = "icons/globe.svg";
pub const ICON_SHIELD: &str = "icons/shield.svg";
pub const ICON_REFRESH: &str = "icons/refresh.svg";
pub const ICON_POWER: &str = "icons/power.svg";
pub const ICON_LOG_OUT: &str = "icons/log-out.svg";
pub const ICON_CHECK: &str = "icons/check.svg";
pub const ICON_ALERT: &str = "icons/alert.svg";
pub const ICON_ARROW_RIGHT: &str = "icons/arrow-right.svg";
pub const ICON_MINUS: &str = "icons/minus.svg";
pub const ICON_SQUARE: &str = "icons/square.svg";
pub const ICON_RESTORE: &str = "icons/restore.svg";
pub const ICON_X: &str = "icons/x.svg";

const LOGO_BYTES: &[u8] = include_bytes!("../icons/128x128@2x.png");

const FONT_GEIST_400: &[u8] = include_bytes!("../assets/fonts/Geist-400.ttf");
const FONT_GEIST_500: &[u8] = include_bytes!("../assets/fonts/Geist-500.ttf");
const FONT_GEIST_600: &[u8] = include_bytes!("../assets/fonts/Geist-600.ttf");
const FONT_GEIST_700: &[u8] = include_bytes!("../assets/fonts/Geist-700.ttf");
const FONT_GEIST_MONO_400: &[u8] = include_bytes!("../assets/fonts/GeistMono-400.ttf");
const FONT_GEIST_MONO_500: &[u8] = include_bytes!("../assets/fonts/GeistMono-500.ttf");

// Clean 24x24 Lucide-style SVGs rendered with explicit opaque white strokes
// so GPUI's `SvgRenderer` extracts a crisp alpha mask and tints via `text_color`.

const SVG_ZAP: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>"##;

const SVG_GAMEPAD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="11" x2="10" y2="11"/><line x1="8" y1="9" x2="8" y2="13"/><line x1="15" y1="12" x2="15.01" y2="12"/><line x1="18" y1="10" x2="18.01" y2="10"/><path d="M17.32 5H6.68a4 4 0 0 0-3.978 3.59c-.006.052-.01.101-.017.152C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258-.007-.05-.011-.1-.017-.151A4 4 0 0 0 17.32 5z"/></svg>"##;

const SVG_SLIDERS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="21" y1="4" x2="14" y2="4"/><line x1="10" y1="4" x2="3" y2="4"/><line x1="21" y1="12" x2="12" y2="12"/><line x1="8" y1="12" x2="3" y2="12"/><line x1="21" y1="20" x2="16" y2="20"/><line x1="12" y1="20" x2="3" y2="20"/><line x1="14" y1="2" x2="14" y2="6"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="16" y1="18" x2="16" y2="22"/></svg>"##;

const SVG_ACTIVITY: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>"##;

const SVG_SETTINGS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/></svg>"##;

const SVG_GLOBE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>"##;

const SVG_SHIELD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>"##;

const SVG_REFRESH: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>"##;

const SVG_POWER: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>"##;

const SVG_LOG_OUT: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>"##;

const SVG_CHECK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>"##;

const SVG_ALERT: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>"##;

const SVG_ARROW_RIGHT: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>"##;

const SVG_MINUS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/></svg>"##;

const SVG_SQUARE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="5" width="14" height="14" rx="1.5"/></svg>"##;

const SVG_RESTORE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="7" width="12" height="12" rx="1.5"/><path d="M8 7V5.5A1.5 1.5 0 0 1 9.5 4H18a2 2 0 0 1 2 2v8.5a1.5 1.5 0 0 1-1.5 1.5H16"/></svg>"##;

const SVG_X: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>"##;

const ASSET_ENTRIES: &[(&str, &[u8])] = &[
    (LOGO_PNG, LOGO_BYTES),
    (ICON_ZAP, SVG_ZAP),
    (ICON_GAMEPAD, SVG_GAMEPAD),
    (ICON_SLIDERS, SVG_SLIDERS),
    (ICON_ACTIVITY, SVG_ACTIVITY),
    (ICON_SETTINGS, SVG_SETTINGS),
    (ICON_GLOBE, SVG_GLOBE),
    (ICON_SHIELD, SVG_SHIELD),
    (ICON_REFRESH, SVG_REFRESH),
    (ICON_POWER, SVG_POWER),
    (ICON_LOG_OUT, SVG_LOG_OUT),
    (ICON_CHECK, SVG_CHECK),
    (ICON_ALERT, SVG_ALERT),
    (ICON_ARROW_RIGHT, SVG_ARROW_RIGHT),
    (ICON_MINUS, SVG_MINUS),
    (ICON_SQUARE, SVG_SQUARE),
    (ICON_RESTORE, SVG_RESTORE),
    (ICON_X, SVG_X),
];

/// Embedded asset source registered on the GPUI `Application`.
pub struct EmbeddedAssets;

impl AssetSource for EmbeddedAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let found = ASSET_ENTRIES
            .iter()
            .find(|(key, _)| *key == path)
            .map(|(_, bytes)| Cow::Borrowed(*bytes));
        Ok(found)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let prefix = if path.is_empty() || path.ends_with('/') {
            path.to_string()
        } else {
            format!("{path}/")
        };
        Ok(ASSET_ENTRIES
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, _)| SharedString::from(*key))
            .collect())
    }
}

/// Returns all bundled Geist and Geist Mono TrueType font weights for GPUI registration.
pub fn bundled_fonts() -> Vec<Cow<'static, [u8]>> {
    vec![
        Cow::Borrowed(FONT_GEIST_400),
        Cow::Borrowed(FONT_GEIST_500),
        Cow::Borrowed(FONT_GEIST_600),
        Cow::Borrowed(FONT_GEIST_700),
        Cow::Borrowed(FONT_GEIST_MONO_400),
        Cow::Borrowed(FONT_GEIST_MONO_500),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_embedded_assets_load_cleanly() {
        let source = EmbeddedAssets;
        for &(path, _) in ASSET_ENTRIES {
            let bytes = source
                .load(path)
                .expect("asset load should not error")
                .expect("asset should exist");
            assert!(!bytes.is_empty(), "asset {path} must not be empty");
            if path.ends_with(".svg") {
                let text = std::str::from_utf8(&bytes).expect("SVG must be UTF-8");
                assert!(text.starts_with("<svg"), "invalid SVG header for {path}");
                assert!(text.ends_with("</svg>"), "invalid SVG footer for {path}");
            } else if path.ends_with(".png") {
                assert_eq!(&bytes[..4], b"\x89PNG", "logo must be a valid PNG");
            }
        }
        assert!(source.load("icons/nonexistent.svg").expect("ok").is_none());
    }

    #[test]
    fn bundled_fonts_include_all_six_geist_weights() {
        let fonts = bundled_fonts();
        assert_eq!(fonts.len(), 6);
        for font in fonts {
            assert!(font.len() > 10_000, "TTF font payload unexpectedly small");
        }
    }
}
