use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, Visuals};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiTheme {
    #[default]
    WinScpLight,
    WindowsDark,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct ThemeColors {
    pub active_header_bg: Color32,
    pub active_header_fg: Color32,
    pub inactive_header_bg: Color32,
    pub inactive_header_fg: Color32,
    pub pane_bg: Color32,
    pub toolbar_bg: Color32,
    pub statusbar_bg: Color32,
    pub keybar_bg: Color32,
    pub keybar_key_bg: Color32,
    pub border: Color32,
    pub selected_bg: Color32,
    pub muted_text: Color32,
}

pub fn colors(theme: UiTheme) -> ThemeColors {
    match theme {
        UiTheme::WinScpLight => ThemeColors {
            active_header_bg: Color32::from_rgb(0, 120, 215),
            active_header_fg: Color32::WHITE,
            inactive_header_bg: Color32::from_rgb(225, 225, 225),
            inactive_header_fg: Color32::from_rgb(51, 51, 51),
            pane_bg: Color32::WHITE,
            toolbar_bg: Color32::from_rgb(240, 240, 240),
            statusbar_bg: Color32::from_rgb(240, 240, 240),
            keybar_bg: Color32::from_rgb(240, 240, 240),
            keybar_key_bg: Color32::from_rgb(225, 225, 225),
            border: Color32::from_rgb(204, 204, 204),
            selected_bg: Color32::from_rgb(204, 232, 255),
            muted_text: Color32::from_rgb(105, 105, 105),
        },
        UiTheme::WindowsDark => ThemeColors {
            active_header_bg: Color32::from_rgb(0, 120, 215),
            active_header_fg: Color32::WHITE,
            inactive_header_bg: Color32::from_rgb(45, 45, 48),
            inactive_header_fg: Color32::from_rgb(204, 204, 204),
            pane_bg: Color32::from_rgb(30, 30, 30),
            toolbar_bg: Color32::from_rgb(37, 37, 38),
            statusbar_bg: Color32::from_rgb(37, 37, 38),
            keybar_bg: Color32::from_rgb(37, 37, 38),
            keybar_key_bg: Color32::from_rgb(51, 51, 55),
            border: Color32::from_rgb(60, 60, 60),
            selected_bg: Color32::from_rgb(9, 71, 113),
            muted_text: Color32::from_rgb(156, 156, 156),
        },
    }
}

pub fn apply_theme(ctx: &egui::Context, theme: UiTheme) {
    let target_egui_theme = match theme {
        UiTheme::WinScpLight => egui::Theme::Light,
        UiTheme::WindowsDark => egui::Theme::Dark,
    };
    ctx.set_theme(target_egui_theme);

    let mut style = egui::Style::default();
    let radius = CornerRadius::same(2);

    match theme {
        UiTheme::WinScpLight => {
            let mut v = Visuals::light();
            v.panel_fill = Color32::from_rgb(240, 240, 240);
            v.window_fill = Color32::from_rgb(240, 240, 240);
            v.extreme_bg_color = Color32::WHITE;
            v.faint_bg_color = Color32::from_rgb(246, 249, 253);
            v.selection.bg_fill = Color32::from_rgb(204, 232, 255);
            v.selection.stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            let shadow = egui::Shadow {
                offset: [1, 2],
                blur: 6,
                spread: 0,
                color: Color32::from_black_alpha(38),
            };
            v.window_corner_radius = radius;
            v.menu_corner_radius = radius;
            v.window_shadow = shadow;
            v.popup_shadow = shadow;
            v.window_stroke = Stroke::new(1.0, Color32::from_rgb(180, 180, 180));

            v.widgets.noninteractive.bg_fill = Color32::from_rgb(240, 240, 240);
            v.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(240, 240, 240);
            v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(204, 204, 204));
            v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(24, 24, 24));
            v.widgets.noninteractive.corner_radius = radius;

            v.widgets.inactive.bg_fill = Color32::from_rgb(225, 225, 225);
            v.widgets.inactive.weak_bg_fill = Color32::from_rgb(232, 232, 232);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(173, 173, 173));
            v.widgets.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(24, 24, 24));
            v.widgets.inactive.corner_radius = radius;

            v.widgets.hovered.bg_fill = Color32::from_rgb(229, 241, 251);
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(229, 241, 251);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 0, 0));
            v.widgets.hovered.corner_radius = radius;

            v.widgets.active.bg_fill = Color32::from_rgb(204, 228, 247);
            v.widgets.active.weak_bg_fill = Color32::from_rgb(204, 228, 247);
            v.widgets.active.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 84, 153));
            v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 0, 0));
            v.widgets.active.corner_radius = radius;

            v.widgets.open.bg_fill = Color32::from_rgb(229, 241, 251);
            v.widgets.open.weak_bg_fill = Color32::from_rgb(229, 241, 251);
            v.widgets.open.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            v.widgets.open.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 0, 0));
            v.widgets.open.corner_radius = radius;

            style.visuals = v;
        }
        UiTheme::WindowsDark => {
            let mut v = Visuals::dark();
            v.extreme_bg_color = Color32::from_rgb(30, 30, 30);
            v.panel_fill = Color32::from_rgb(37, 37, 38);
            v.window_fill = Color32::from_rgb(37, 37, 38);
            v.faint_bg_color = Color32::from_rgb(42, 45, 46);
            v.selection.bg_fill = Color32::from_rgb(9, 71, 113);
            v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
            let shadow = egui::Shadow {
                offset: [1, 2],
                blur: 6,
                spread: 0,
                color: Color32::from_black_alpha(38),
            };
            v.window_corner_radius = radius;
            v.menu_corner_radius = radius;
            v.window_shadow = shadow;
            v.popup_shadow = shadow;
            v.window_stroke = Stroke::new(1.0, Color32::from_rgb(69, 69, 69));

            v.widgets.noninteractive.bg_fill = Color32::from_rgb(37, 37, 38);
            v.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(37, 37, 38);
            v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(60, 60, 60));
            v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(220, 220, 220));
            v.widgets.noninteractive.corner_radius = radius;

            v.widgets.inactive.bg_fill = Color32::from_rgb(51, 51, 55);
            v.widgets.inactive.weak_bg_fill = Color32::from_rgb(45, 45, 48);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(67, 67, 70));
            v.widgets.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(225, 225, 225));
            v.widgets.inactive.corner_radius = radius;

            v.widgets.hovered.bg_fill = Color32::from_rgb(62, 62, 66);
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(62, 62, 66);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
            v.widgets.hovered.corner_radius = radius;

            v.widgets.active.bg_fill = Color32::from_rgb(9, 71, 113);
            v.widgets.active.weak_bg_fill = Color32::from_rgb(9, 71, 113);
            v.widgets.active.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
            v.widgets.active.corner_radius = radius;

            v.widgets.open.bg_fill = Color32::from_rgb(51, 51, 55);
            v.widgets.open.weak_bg_fill = Color32::from_rgb(51, 51, 55);
            v.widgets.open.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            v.widgets.open.fg_stroke = Stroke::new(1.0, Color32::WHITE);
            v.widgets.open.corner_radius = radius;

            style.visuals = v;
        }
    }

    style.spacing.item_spacing = egui::vec2(5.0, 3.0);
    style.spacing.button_padding = egui::vec2(6.0, 2.0);
    style.spacing.window_margin = egui::Margin::symmetric(12, 10);
    style.spacing.menu_margin = egui::Margin::same(4);

    style.text_styles.insert(TextStyle::Body, FontId::proportional(13.0));
    style.text_styles.insert(TextStyle::Button, FontId::proportional(13.0));
    style.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.5));
    style.text_styles.insert(TextStyle::Small, FontId::proportional(11.5));
    style.text_styles.insert(TextStyle::Heading, FontId::proportional(15.0));

    ctx.set_style_of(target_egui_theme, style);
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let proportional_candidates = [
        // Windows
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        // Linux (Debian/Ubuntu, Fedora/RHEL, Arch)
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        // macOS
        "/System/Library/Fonts/SFNS.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial.ttf",
    ];

    let mut loaded_prop = false;
    for path in proportional_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("ui_proportional".to_owned(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "ui_proportional".to_owned());
            loaded_prop = true;
            break;
        }
    }

    let mono_candidates = [
        // Windows
        r"C:\Windows\Fonts\consola.ttf",
        // Linux (Debian/Ubuntu, Fedora/RHEL, Arch)
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
        // macOS
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ];

    let mut loaded_mono = false;
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("ui_monospace".to_owned(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "ui_monospace".to_owned());
            loaded_mono = true;
            break;
        }
    }

    if loaded_prop {
        let mono_list = fonts.families.entry(FontFamily::Monospace).or_default();
        if loaded_mono {
            mono_list.push("ui_proportional".to_owned());
        } else {
            mono_list.insert(0, "ui_proportional".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

const APP_ICON_BYTES: &[u8] = include_bytes!("../assets/Application.ico");

pub fn load_app_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(APP_ICON_BYTES).ok()?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_icon_loads_valid_rgba() {
        let icon = load_app_icon().expect("Application.ico must decode into IconData");
        assert!(icon.width > 0 && icon.height > 0);
        assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);
    }
}
