use egui::{
    pos2, vec2, Color32, CornerRadius, Painter, Pos2, Rect, Response, Sense, Shape, Stroke,
    StrokeKind, TextStyle, Ui,
};
use rscp_core::{EntryKind, RemoteEntry};
use std::f32::consts::{FRAC_PI_4, PI};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum IconKind {
    // Files & Folders
    Folder,
    FolderOpen,
    FolderUp,
    FileGeneric,
    FileCode,
    FileText,
    FileConfig,
    FileScript,
    FileArchive,
    FileImage,
    FilePdf,
    FileExecutable,
    Symlink,
    // File Actions
    Upload,
    Download,
    View,
    Edit,
    Rename,
    Copy,
    Move,
    Duplicate,
    NewFolder,
    NewFile,
    NewSymlink,
    Delete,
    Properties,
    Clipboard,
    ExternalOpen,
    Save,
    // Navigation & View
    Refresh,
    Home,
    Back,
    Forward,
    Bookmark,
    Commander,
    Explorer,
    // Selection / Mark
    SelectAll,
    UnselectAll,
    InvertSelection,
    SelectMask,
    // Commands & Tools
    Sync,
    KeepUpToDate,
    Compare,
    SyncBrowse,
    Find,
    Console,
    TerminalSsh,
    CustomCmd,
    Checksum,
    TransferSettings,
    GenerateUrl,
    Import,
    Cleanup,
    ServerInfo,
    // Session / Security / Protocols / Advanced Categories
    Site,
    SiteFolder,
    Connect,
    Disconnect,
    Settings,
    Key,
    Proxy,
    Tunnel,
    Lock,
    Cloud,
    // Queue & Lifecycle
    Pause,
    Play,
    Stop,
    Retry,
    ArrowUp,
    ArrowDown,
    TabNew,
    TabClose,
    Quit,
    // Misc / Preferences
    ThemeLight,
    ThemeDark,
    Language,
    Warning,
    Info,
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogBtnStyle {
    Standard,
    Primary,
    Danger,
}

pub fn icon_for_entry(entry: &RemoteEntry) -> IconKind {
    match entry.kind {
        EntryKind::Directory => {
            if entry.name == ".." {
                IconKind::FolderUp
            } else {
                IconKind::Folder
            }
        }
        EntryKind::Symlink => IconKind::Symlink,
        EntryKind::File | EntryKind::Other => match entry.extension().to_ascii_lowercase().as_str()
        {
            "txt" | "md" | "log" | "rst" | "rtf" | "csv" => IconKind::FileText,
            "toml" | "json" | "yaml" | "yml" | "ini" | "conf" | "cfg" | "xml" | "env" => {
                IconKind::FileConfig
            }
            "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd" => IconKind::FileScript,
            "pdf" => IconKind::FilePdf,
            "exe" | "dll" | "msi" | "com" | "so" | "dylib" => IconKind::FileExecutable,
            "rs" | "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "py" | "js" | "mjs" | "cjs"
            | "ts" | "tsx" | "jsx" | "html" | "htm" | "css" | "scss" | "sql" | "go" | "java"
            | "cs" | "php" | "rb" | "lua" | "pas" | "dfm" | "kt" | "swift" => IconKind::FileCode,
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst" | "iso" | "cab"
            | "jar" | "war" => IconKind::FileArchive,
            "png" | "jpg" | "jpeg" | "gif" | "bmp" | "ico" | "webp" | "svg" | "tif" | "tiff"
            | "psd" => IconKind::FileImage,
            _ => IconKind::FileGeneric,
        },
    }
}

pub fn draw_icon(ui: &mut Ui, kind: IconKind, size: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_icon(ui.painter(), rect, kind);
    }
    response
}

pub fn icon_button(ui: &mut Ui, kind: IconKind, label: &str, tooltip: &str) -> Response {
    icon_toggle_button(ui, kind, label, tooltip, false)
}

pub fn icon_toggle_button(
    ui: &mut Ui,
    kind: IconKind,
    label: &str,
    tooltip: &str,
    active: bool,
) -> Response {
    let icon_size = 14.0;
    let pad_x = 5.0;
    let gap = 4.0;
    let height = 22.0;
    let font_id = TextStyle::Button.resolve(ui.style());
    let enabled = ui.is_enabled();
    let dark = ui.visuals().dark_mode;

    let galley = if label.is_empty() {
        None
    } else {
        Some(ui.painter().layout_no_wrap(
            label.to_owned(),
            font_id,
            ui.visuals().widgets.inactive.text_color(),
        ))
    };

    let width = match &galley {
        Some(g) => (pad_x + icon_size + gap + g.size().x + pad_x).ceil(),
        None => 24.0,
    };

    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), sense);
    if ui.is_rect_visible(rect) {
        let visuals = ui.style().interact(&response);
        if enabled && active {
            let fill = if dark {
                Color32::from_rgb(9, 71, 113)
            } else {
                Color32::from_rgb(204, 232, 255)
            };
            let stroke = Stroke::new(1.0, Color32::from_rgb(0, 120, 215));
            ui.painter()
                .rect(rect, CornerRadius::same(2), fill, stroke, StrokeKind::Inside);
        } else if enabled
            && (response.hovered() || response.is_pointer_button_down_on() || response.has_focus())
        {
            ui.painter().rect(
                rect,
                CornerRadius::same(2),
                visuals.bg_fill,
                visuals.bg_stroke,
                StrokeKind::Inside,
            );
        }

        let icon_x = if galley.is_some() {
            rect.min.x + pad_x
        } else {
            rect.center().x - icon_size * 0.5
        };
        let icon_y = rect.center().y - icon_size * 0.5;
        let icon_rect =
            Rect::from_min_size(pos2(icon_x.round(), icon_y.round()), vec2(icon_size, icon_size));
        paint_icon(ui.painter(), icon_rect, kind);

        if !enabled {
            let bg = ui.visuals().panel_fill;
            ui.painter().rect_filled(
                icon_rect,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 145),
            );
        }

        if let Some(g) = galley {
            let text_color = if !enabled {
                ui.visuals().weak_text_color()
            } else if active && dark {
                Color32::WHITE
            } else {
                visuals.text_color()
            };
            let text_pos = pos2(
                (icon_rect.max.x + gap).round(),
                (rect.center().y - g.size().y * 0.5).round(),
            );
            ui.painter().galley(text_pos, g, text_color);
        }
    }

    if tooltip.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip)
    }
}

pub fn header_icon_button(
    ui: &mut Ui,
    kind: IconKind,
    tooltip: &str,
    on_active_header: bool,
) -> Response {
    let icon_size = 14.0;
    let enabled = ui.is_enabled();
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(22.0, 20.0), sense);

    if ui.is_rect_visible(rect) {
        if on_active_header {
            let fill = if response.is_pointer_button_down_on() {
                Color32::from_rgb(204, 228, 247)
            } else if response.hovered() {
                Color32::WHITE
            } else {
                Color32::from_rgba_unmultiplied(255, 255, 255, 224)
            };
            let stroke = Stroke::new(1.0, Color32::from_rgba_unmultiplied(0, 68, 128, 130));
            ui.painter()
                .rect(rect, CornerRadius::same(2), fill, stroke, StrokeKind::Inside);
        } else if enabled && (response.hovered() || response.is_pointer_button_down_on()) {
            let visuals = ui.style().interact(&response);
            ui.painter().rect(
                rect,
                CornerRadius::same(2),
                visuals.bg_fill,
                visuals.bg_stroke,
                StrokeKind::Inside,
            );
        }

        let icon_rect = Rect::from_min_size(
            pos2(
                (rect.center().x - icon_size * 0.5).round(),
                (rect.center().y - icon_size * 0.5).round(),
            ),
            vec2(icon_size, icon_size),
        );
        paint_icon(ui.painter(), icon_rect, kind);
    }

    if tooltip.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip)
    }
}

pub fn close_tab_button(ui: &mut Ui, tooltip: &str) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = response.hovered() || response.is_pointer_button_down_on();
        if hovered {
            let fill = if response.is_pointer_button_down_on() {
                Color32::from_rgb(196, 17, 35)
            } else {
                Color32::from_rgb(232, 17, 35)
            };
            ui.painter()
                .rect_filled(rect, CornerRadius::same(2), fill);
        }
        let fg = if hovered {
            Color32::WHITE
        } else {
            ui.visuals().weak_text_color()
        };
        let c = rect.center();
        let d = 3.2;
        let st = Stroke::new(1.35, fg);
        ui.painter()
            .line_segment([pos2(c.x - d, c.y - d), pos2(c.x + d, c.y + d)], st);
        ui.painter()
            .line_segment([pos2(c.x + d, c.y - d), pos2(c.x - d, c.y + d)], st);
    }
    if tooltip.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip)
    }
}

pub fn clear_inline_button(ui: &mut Ui, tooltip: &str) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = response.hovered() || response.is_pointer_button_down_on();
        if hovered {
            let visuals = ui.style().interact(&response);
            ui.painter().rect(
                rect,
                CornerRadius::same(2),
                visuals.bg_fill,
                visuals.bg_stroke,
                StrokeKind::Inside,
            );
        }
        let fg = if hovered {
            Color32::from_rgb(202, 46, 42)
        } else {
            ui.visuals().weak_text_color()
        };
        let c = rect.center();
        let d = 3.2;
        let st = Stroke::new(1.35, fg);
        ui.painter()
            .line_segment([pos2(c.x - d, c.y - d), pos2(c.x + d, c.y + d)], st);
        ui.painter()
            .line_segment([pos2(c.x + d, c.y - d), pos2(c.x - d, c.y + d)], st);
    }
    if tooltip.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip)
    }
}

pub fn menu_item(
    ui: &mut egui::Ui,
    kind: IconKind,
    label: &str,
    shortcut: &str,
    enabled: bool,
) -> egui::Response {
    let row_height = 24.0;
    let label_font = TextStyle::Button.resolve(ui.style());
    let sc_font = TextStyle::Small.resolve(ui.style());
    let approx_label_w = ui
        .painter()
        .layout_no_wrap(label.to_owned(), label_font.clone(), Color32::TRANSPARENT)
        .size()
        .x;
    let approx_sc_w = if shortcut.is_empty() {
        0.0
    } else {
        ui.painter()
            .layout_no_wrap(shortcut.to_owned(), sc_font.clone(), Color32::TRANSPARENT)
            .size()
            .x
            + 20.0
    };
    let min_needed = (28.0 + approx_label_w + approx_sc_w + 14.0).ceil();
    let width = ui.available_width().clamp(236.0, 268.0).max(min_needed);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(width, row_height), sense);

    if ui.is_rect_visible(rect) {
        let dark = ui.visuals().dark_mode;
        let highlighted =
            enabled && (response.hovered() || response.is_pointer_button_down_on() || response.has_focus());

        if highlighted {
            let fill = if dark {
                Color32::from_rgb(9, 71, 113)
            } else {
                Color32::from_rgb(204, 232, 255)
            };
            ui.painter().rect(
                rect,
                CornerRadius::same(2),
                fill,
                Stroke::new(1.0, Color32::from_rgb(0, 120, 215)),
                StrokeKind::Inside,
            );
        }

        let icon_size = 15.0;
        let icon_rect = Rect::from_min_size(
            pos2(
                (rect.min.x + 4.5).round(),
                (rect.center().y - icon_size * 0.5).round(),
            ),
            vec2(icon_size, icon_size),
        );
        paint_icon(ui.painter(), icon_rect, kind);
        if !enabled {
            let bg = ui.visuals().window_fill;
            ui.painter().rect_filled(
                icon_rect,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 145),
            );
        }

        let text_color = if enabled {
            if highlighted && dark {
                Color32::WHITE
            } else {
                ui.visuals().text_color()
            }
        } else {
            ui.visuals().weak_text_color()
        };

        let label_font = TextStyle::Button.resolve(ui.style());
        let label_galley = ui
            .painter()
            .layout_no_wrap(label.to_owned(), label_font, text_color);
        let label_pos = pos2(
            (rect.min.x + 28.0).round(),
            (rect.center().y - label_galley.size().y * 0.5).round(),
        );
        ui.painter().galley(label_pos, label_galley, text_color);

        if !shortcut.is_empty() {
            let sc_color = ui.visuals().weak_text_color();
            let sc_font = TextStyle::Small.resolve(ui.style());
            let sc_galley = ui
                .painter()
                .layout_no_wrap(shortcut.to_owned(), sc_font, sc_color);
            let sc_pos = pos2(
                (rect.max.x - 10.0 - sc_galley.size().x).round(),
                (rect.center().y - sc_galley.size().y * 0.5).round(),
            );
            ui.painter().galley(sc_pos, sc_galley, sc_color);
        }
    }

    response
}

/// Menu row that opens a nested menu; looks like [`menu_item`] with an arrow at the right edge.
pub fn submenu_item<R>(
    ui: &mut egui::Ui,
    kind: IconKind,
    label: &str,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<egui::InnerResponse<R>> {
    let response = menu_item(ui, kind, label, "▶", true);
    egui::containers::menu::SubMenu::new().show(ui, &response, content)
}

pub fn dialog_button(
    ui: &mut egui::Ui,
    kind: Option<IconKind>,
    label: &str,
    style: DialogBtnStyle,
    enabled: bool,
) -> egui::Response {
    let min_width = 86.0;
    let height = 26.0;
    let pad_x = 10.0;
    let icon_size = 14.0;
    let gap = 5.0;

    let dark = ui.visuals().dark_mode;
    let font_id = TextStyle::Button.resolve(ui.style());
    let temp_galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id.clone(), ui.visuals().text_color());
    let content_width = if kind.is_some() {
        icon_size + gap + temp_galley.size().x
    } else {
        temp_galley.size().x
    };
    let width = (content_width + pad_x * 2.0).ceil().max(min_width);

    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), sense);

    if ui.is_rect_visible(rect) {
        let hovered = enabled && response.hovered();
        let active = enabled && response.is_pointer_button_down_on();

        let (fill, border, text_color) = if !enabled {
            let bg = if dark {
                Color32::from_rgb(45, 45, 48)
            } else {
                Color32::from_rgb(236, 236, 236)
            };
            let bd = if dark {
                Color32::from_rgb(65, 65, 68)
            } else {
                Color32::from_rgb(204, 204, 204)
            };
            (bg, bd, ui.visuals().weak_text_color())
        } else {
            match style {
                DialogBtnStyle::Primary => {
                    let bg = match (dark, active, hovered) {
                        (true, true, _) => Color32::from_rgb(9, 71, 113),
                        (true, false, true) => Color32::from_rgb(17, 119, 187),
                        (true, false, false) => Color32::from_rgb(14, 99, 156),
                        (false, true, _) => Color32::from_rgb(204, 228, 247),
                        (false, false, true) => Color32::from_rgb(210, 231, 250),
                        (false, false, false) => Color32::from_rgb(229, 241, 251),
                    };
                    let bd = if active && !dark {
                        Color32::from_rgb(0, 84, 153)
                    } else {
                        Color32::from_rgb(0, 120, 215)
                    };
                    let fg = if dark {
                        Color32::WHITE
                    } else {
                        Color32::from_rgb(12, 32, 54)
                    };
                    (bg, bd, fg)
                }
                DialogBtnStyle::Danger => {
                    let bg = match (dark, active, hovered) {
                        (true, true, _) => Color32::from_rgb(86, 20, 20),
                        (true, false, true) => Color32::from_rgb(138, 34, 34),
                        (true, false, false) => Color32::from_rgb(110, 27, 27),
                        (false, true, _) => Color32::from_rgb(245, 183, 189),
                        (false, false, true) => Color32::from_rgb(250, 210, 214),
                        (false, false, false) => Color32::from_rgb(253, 231, 233),
                    };
                    let bd = Color32::from_rgb(196, 43, 28);
                    let fg = if dark {
                        Color32::WHITE
                    } else {
                        Color32::from_rgb(138, 20, 14)
                    };
                    (bg, bd, fg)
                }
                DialogBtnStyle::Standard => {
                    let bg = match (dark, active, hovered) {
                        (true, true, _) => Color32::from_rgb(45, 45, 48),
                        (true, false, true) => Color32::from_rgb(72, 72, 77),
                        (true, false, false) => Color32::from_rgb(58, 58, 61),
                        (false, true, _) => Color32::from_rgb(204, 228, 247),
                        (false, false, true) => Color32::from_rgb(229, 241, 251),
                        (false, false, false) => Color32::from_rgb(232, 232, 232),
                    };
                    let bd = if active || hovered {
                        Color32::from_rgb(0, 120, 215)
                    } else if dark {
                        Color32::from_rgb(90, 90, 94)
                    } else {
                        Color32::from_rgb(173, 173, 173)
                    };
                    let fg = if dark {
                        Color32::from_rgb(232, 232, 232)
                    } else {
                        Color32::from_rgb(24, 24, 24)
                    };
                    (bg, bd, fg)
                }
            }
        };

        ui.painter().rect(
            rect,
            CornerRadius::same(2),
            fill,
            Stroke::new(1.0, border),
            StrokeKind::Inside,
        );

        if response.has_focus() {
            // Enter presses this one, and not the default button.
            ui.painter().rect_stroke(
                rect.shrink(3.0),
                CornerRadius::same(1),
                Stroke::new(1.0, text_color),
                StrokeKind::Inside,
            );
        }

        let galley = ui
            .painter()
            .layout_no_wrap(label.to_owned(), font_id, text_color);
        let start_x = rect.center().x - content_width * 0.5;
        let text_x = if let Some(icon_kind) = kind {
            let icon_rect = Rect::from_min_size(
                pos2(start_x.round(), (rect.center().y - icon_size * 0.5).round()),
                vec2(icon_size, icon_size),
            );
            paint_icon(ui.painter(), icon_rect, icon_kind);
            if !enabled {
                ui.painter().rect_filled(
                    icon_rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(fill.r(), fill.g(), fill.b(), 145),
                );
            }
            start_x + icon_size + gap
        } else {
            start_x
        };

        let text_pos = pos2(
            text_x.round(),
            (rect.center().y - galley.size().y * 0.5).round(),
        );
        ui.painter().galley(text_pos, galley, text_color);
    }

    response
}

pub fn paint_icon(painter: &Painter, rect: Rect, kind: IconKind) {
    let s = rect.width().min(rect.height());
    let ox = rect.min.x + (rect.width() - s) * 0.5;
    let oy = rect.min.y + (rect.height() - s) * 0.5;
    let p = |x: f32, y: f32| -> Pos2 { pos2(ox + x * s / 16.0, oy + y * s / 16.0) };
    let r = |x0: f32, y0: f32, x1: f32, y1: f32| -> Rect { Rect::from_min_max(p(x0, y0), p(x1, y1)) };
    let sw = (s / 16.0).max(1.0);

    let folder_fill = Color32::from_rgb(245, 206, 84);
    let folder_dark = Color32::from_rgb(218, 169, 44);
    let folder_border = Color32::from_rgb(168, 124, 24);
    let blue = Color32::from_rgb(0, 114, 198);
    let blue_dark = Color32::from_rgb(0, 76, 140);
    let blue_light = Color32::from_rgb(76, 166, 232);
    let teal = Color32::from_rgb(0, 136, 156);
    let green = Color32::from_rgb(46, 158, 68);
    let green_dark = Color32::from_rgb(28, 112, 46);
    let red = Color32::from_rgb(212, 52, 48);
    let red_dark = Color32::from_rgb(156, 30, 28);
    let amber = Color32::from_rgb(246, 190, 38);
    let amber_dark = Color32::from_rgb(176, 118, 0);
    let gray = Color32::from_rgb(104, 112, 120);
    let gray_dark = Color32::from_rgb(64, 70, 76);
    let paper = Color32::from_rgb(252, 252, 252);
    let paper_edge = Color32::from_rgb(132, 142, 154);

    match kind {
        // ── Files & Folders ──────────────────────────────────────────────
        IconKind::Folder | IconKind::SiteFolder => {
            let tab_fill = if kind == IconKind::SiteFolder {
                Color32::from_rgb(236, 182, 52)
            } else {
                folder_dark
            };
            painter.rect_filled(r(1.5, 2.5, 7.0, 5.5), CornerRadius::same(1), tab_fill);
            painter.rect(
                r(1.5, 4.5, 14.5, 13.5),
                CornerRadius::same(1),
                folder_fill,
                Stroke::new(sw, folder_border),
                StrokeKind::Inside,
            );
            painter.line_segment([p(2.0, 4.5), p(6.8, 4.5)], Stroke::new(sw, folder_fill));
            painter.line_segment([p(1.5, 2.5), p(6.5, 2.5)], Stroke::new(sw, folder_border));
            painter.line_segment([p(1.5, 2.5), p(1.5, 5.0)], Stroke::new(sw, folder_border));
            painter.line_segment([p(6.5, 2.5), p(7.5, 4.5)], Stroke::new(sw, folder_border));
            painter.line_segment(
                [p(2.5, 6.2), p(13.5, 6.2)],
                Stroke::new(sw * 0.8, Color32::from_rgb(255, 232, 148)),
            );
        }
        IconKind::FolderOpen => {
            painter.rect(
                r(1.5, 3.0, 12.5, 12.5),
                CornerRadius::same(1),
                folder_dark,
                Stroke::new(sw, folder_border),
                StrokeKind::Inside,
            );
            let front = vec![p(1.5, 13.0), p(3.2, 6.5), p(15.0, 6.5), p(13.2, 13.0)];
            painter.add(Shape::convex_polygon(
                front,
                folder_fill,
                Stroke::new(sw, folder_border),
            ));
        }
        IconKind::FolderUp => {
            paint_icon(painter, rect, IconKind::Folder);
            let tri = vec![p(11.0, 6.2), p(14.5, 9.8), p(7.5, 9.8)];
            painter.add(Shape::convex_polygon(tri, blue, Stroke::NONE));
            painter.rect_filled(r(9.8, 9.5, 12.2, 14.2), CornerRadius::ZERO, blue);
        }
        IconKind::FileGeneric => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            painter.line_segment(
                [p(4.6, 8.0), p(11.2, 8.0)],
                Stroke::new(sw, Color32::from_rgb(184, 192, 200)),
            );
            painter.line_segment(
                [p(4.6, 10.6), p(10.0, 10.6)],
                Stroke::new(sw, Color32::from_rgb(184, 192, 200)),
            );
        }
        IconKind::FileCode => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            let st = Stroke::new(sw * 1.15, blue);
            painter.line_segment([p(6.8, 7.4), p(4.8, 9.8)], st);
            painter.line_segment([p(4.8, 9.8), p(6.8, 12.2)], st);
            painter.line_segment([p(9.2, 7.4), p(11.2, 9.8)], st);
            painter.line_segment([p(11.2, 9.8), p(9.2, 12.2)], st);
        }
        IconKind::FileText => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            let st = Stroke::new(sw * 1.05, gray_dark);
            painter.line_segment([p(4.6, 6.6), p(11.2, 6.6)], st);
            painter.line_segment([p(4.6, 8.6), p(11.2, 8.6)], st);
            painter.line_segment([p(4.6, 10.6), p(11.2, 10.6)], st);
            painter.line_segment([p(4.6, 12.5), p(8.8, 12.5)], st);
        }
        IconKind::FileConfig => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            // Crisp curly braces { } in amber/orange
            let st = Stroke::new(sw * 1.15, Color32::from_rgb(198, 114, 18));
            // Left brace {
            painter.line_segment([p(6.8, 6.8), p(5.6, 7.6)], st);
            painter.line_segment([p(5.6, 7.6), p(5.6, 9.2)], st);
            painter.line_segment([p(5.6, 9.2), p(4.6, 9.8)], st);
            painter.line_segment([p(4.6, 9.8), p(5.6, 10.4)], st);
            painter.line_segment([p(5.6, 10.4), p(5.6, 12.0)], st);
            painter.line_segment([p(5.6, 12.0), p(6.8, 12.6)], st);
            // Right brace }
            painter.line_segment([p(9.2, 6.8), p(10.4, 7.6)], st);
            painter.line_segment([p(10.4, 7.6), p(10.4, 9.2)], st);
            painter.line_segment([p(10.4, 9.2), p(11.4, 9.8)], st);
            painter.line_segment([p(11.4, 9.8), p(10.4, 10.4)], st);
            painter.line_segment([p(10.4, 10.4), p(10.4, 12.0)], st);
            painter.line_segment([p(10.4, 12.0), p(9.2, 12.6)], st);
        }
        IconKind::FileScript => {
            painter.rect(
                r(2.8, 1.8, 13.2, 14.2),
                CornerRadius::same(1),
                Color32::from_rgb(34, 40, 48),
                Stroke::new(sw, gray_dark),
                StrokeKind::Inside,
            );
            let ear = vec![p(9.6, 1.8), p(13.2, 5.2), p(9.6, 5.2)];
            painter.add(Shape::convex_polygon(
                ear,
                Color32::from_rgb(66, 76, 88),
                Stroke::new(sw * 0.8, gray_dark),
            ));
            let st = Stroke::new(sw * 1.25, Color32::from_rgb(104, 224, 126));
            painter.line_segment([p(4.6, 7.2), p(7.0, 9.2)], st);
            painter.line_segment([p(7.0, 9.2), p(4.6, 11.2)], st);
            painter.line_segment([p(7.8, 11.2), p(11.4, 11.2)], st);
        }
        IconKind::FileArchive => {
            painter.rect(
                r(2.5, 2.0, 13.5, 14.0),
                CornerRadius::same(1),
                Color32::from_rgb(230, 192, 108),
                Stroke::new(sw, folder_border),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(7.2, 2.5, 8.8, 13.5), CornerRadius::ZERO, gray_dark);
            for y in [3.5, 5.5, 7.5, 9.5, 11.5] {
                painter.rect_filled(r(6.6, y, 8.0, y + 1.0), CornerRadius::ZERO, Color32::WHITE);
                painter.rect_filled(
                    r(8.0, y + 0.8, 9.4, y + 1.8),
                    CornerRadius::ZERO,
                    Color32::WHITE,
                );
            }
        }
        IconKind::FileImage => {
            painter.rect(
                r(2.0, 2.5, 14.0, 13.5),
                CornerRadius::same(1),
                Color32::from_rgb(232, 245, 255),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.circle_filled(p(5.5, 5.8), 1.3 * sw, amber);
            let mtn = vec![p(3.0, 12.5), p(7.0, 7.8), p(10.0, 11.0), p(13.0, 12.5)];
            painter.add(Shape::convex_polygon(mtn, green, Stroke::NONE));
            let mtn2 = vec![p(8.2, 12.5), p(11.0, 9.0), p(13.2, 12.5)];
            painter.add(Shape::convex_polygon(mtn2, green_dark, Stroke::NONE));
        }
        IconKind::FilePdf => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            // Red PDF ribbon badge
            painter.rect(
                r(2.0, 7.2, 14.0, 12.6),
                CornerRadius::same(1),
                red,
                Stroke::new(sw * 0.7, red_dark),
                StrokeKind::Inside,
            );
            let w = Stroke::new(sw * 0.95, Color32::WHITE);
            // Tiny crisp P
            painter.line_segment([p(3.6, 8.4), p(3.6, 11.5)], w);
            painter.line_segment([p(3.6, 8.6), p(5.3, 8.6)], w);
            painter.line_segment([p(5.3, 8.6), p(5.3, 10.0)], w);
            painter.line_segment([p(3.6, 10.0), p(5.3, 10.0)], w);
            // Tiny crisp D
            painter.line_segment([p(6.8, 8.4), p(6.8, 11.5)], w);
            painter.line_segment([p(6.8, 8.6), p(8.4, 9.0)], w);
            painter.line_segment([p(8.4, 9.0), p(8.4, 11.0)], w);
            painter.line_segment([p(8.4, 11.0), p(6.8, 11.4)], w);
            // Tiny crisp F
            painter.line_segment([p(10.1, 8.4), p(10.1, 11.5)], w);
            painter.line_segment([p(10.1, 8.6), p(12.2, 8.6)], w);
            painter.line_segment([p(10.1, 10.0), p(11.7, 10.0)], w);
        }
        IconKind::FileExecutable => {
            painter.rect(
                r(1.8, 2.2, 14.2, 13.8),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(2.0, 2.4, 14.0, 5.4), CornerRadius::ZERO, blue);
            painter.circle_filled(p(12.4, 3.9), 0.65 * sw, Color32::WHITE);
            painter.circle_filled(p(10.6, 3.9), 0.65 * sw, Color32::WHITE);
            painter.rect_filled(r(3.6, 7.2, 7.6, 11.6), CornerRadius::same(1), blue_light);
            painter.line_segment([p(9.0, 7.8), p(12.4, 7.8)], Stroke::new(sw, gray));
            painter.line_segment([p(9.0, 9.8), p(12.4, 9.8)], Stroke::new(sw, gray));
            painter.line_segment([p(9.0, 11.6), p(11.6, 11.6)], Stroke::new(sw, gray));
        }
        IconKind::Symlink => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            painter.rect(
                r(7.5, 8.0, 14.5, 14.5),
                CornerRadius::same(1),
                Color32::WHITE,
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.line_segment([p(9.0, 13.0), p(13.0, 9.2)], Stroke::new(sw * 1.2, blue));
            painter.line_segment([p(10.4, 9.2), p(13.0, 9.2)], Stroke::new(sw * 1.1, blue));
            painter.line_segment([p(13.0, 9.2), p(13.0, 11.8)], Stroke::new(sw * 1.1, blue));
        }

        // ── File Actions ─────────────────────────────────────────────────
        IconKind::Upload => {
            let head = vec![p(8.0, 2.0), p(13.8, 8.0), p(2.2, 8.0)];
            painter.add(Shape::convex_polygon(
                head,
                green,
                Stroke::new(sw * 0.8, green_dark),
            ));
            painter.rect(
                r(5.6, 7.6, 10.4, 13.8),
                CornerRadius::ZERO,
                green,
                Stroke::new(sw * 0.8, green_dark),
                StrokeKind::Inside,
            );
        }
        IconKind::Download => {
            painter.rect(
                r(5.6, 2.2, 10.4, 8.4),
                CornerRadius::ZERO,
                blue,
                Stroke::new(sw * 0.8, blue_dark),
                StrokeKind::Inside,
            );
            let head = vec![p(8.0, 14.0), p(2.2, 8.0), p(13.8, 8.0)];
            painter.add(Shape::convex_polygon(
                head,
                blue,
                Stroke::new(sw * 0.8, blue_dark),
            ));
        }
        IconKind::View => {
            // Crisp blue eye
            let top_pts = [
                p(1.6, 8.0),
                p(4.4, 4.6),
                p(8.0, 3.6),
                p(11.6, 4.6),
                p(14.4, 8.0),
            ];
            let bot_pts = [
                p(1.6, 8.0),
                p(4.4, 11.4),
                p(8.0, 12.4),
                p(11.6, 11.4),
                p(14.4, 8.0),
            ];
            let eye_fill = vec![
                p(1.8, 8.0),
                p(4.6, 4.8),
                p(8.0, 3.8),
                p(11.4, 4.8),
                p(14.2, 8.0),
                p(11.4, 11.2),
                p(8.0, 12.2),
                p(4.6, 11.2),
            ];
            painter.add(Shape::convex_polygon(
                eye_fill,
                Color32::from_rgb(236, 246, 255),
                Stroke::NONE,
            ));
            let st = Stroke::new(sw * 1.3, blue);
            for i in 0..4 {
                painter.line_segment([top_pts[i], top_pts[i + 1]], st);
                painter.line_segment([bot_pts[i], bot_pts[i + 1]], st);
            }
            painter.circle_filled(p(8.0, 8.0), 2.7 * sw, blue_light);
            painter.circle_stroke(p(8.0, 8.0), 2.7 * sw, Stroke::new(sw * 0.9, blue_dark));
            painter.circle_filled(p(8.0, 8.0), 1.3 * sw, Color32::from_rgb(18, 40, 68));
            painter.circle_filled(p(7.1, 7.0), 0.55 * sw, Color32::WHITE);
        }
        IconKind::Edit => {
            let body = vec![p(3.2, 11.2), p(10.8, 3.6), p(12.8, 5.6), p(5.2, 13.2)];
            painter.add(Shape::convex_polygon(
                body,
                Color32::from_rgb(245, 198, 66),
                Stroke::new(sw * 0.9, folder_border),
            ));
            let tip = vec![p(2.2, 13.8), p(3.2, 11.2), p(5.2, 13.2)];
            painter.add(Shape::convex_polygon(tip, gray_dark, Stroke::NONE));
            let eraser = vec![p(10.8, 3.6), p(12.2, 2.2), p(14.2, 4.2), p(12.8, 5.6)];
            painter.add(Shape::convex_polygon(
                eraser,
                Color32::from_rgb(228, 122, 122),
                Stroke::new(sw * 0.7, red_dark),
            ));
        }
        IconKind::Rename => {
            // Input box with highlighted text & I-beam cursor
            painter.rect(
                r(1.5, 4.4, 14.5, 11.6),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect_filled(
                r(2.8, 5.8, 9.2, 10.2),
                CornerRadius::ZERO,
                Color32::from_rgb(204, 232, 255),
            );
            // Tiny "A" + "b" strokes
            let txt_st = Stroke::new(sw * 1.0, blue_dark);
            painter.line_segment([p(3.6, 9.6), p(4.7, 6.4)], txt_st);
            painter.line_segment([p(4.7, 6.4), p(5.8, 9.6)], txt_st);
            painter.line_segment([p(4.0, 8.6), p(5.4, 8.6)], txt_st);
            painter.line_segment([p(7.1, 6.3), p(7.1, 9.6)], txt_st);
            painter.circle_stroke(p(7.9, 8.5), 0.9 * sw, txt_st);
            // Crisp I-beam cursor
            let cur = Stroke::new(sw * 1.1, gray_dark);
            painter.line_segment([p(11.4, 2.5), p(11.4, 13.5)], cur);
            painter.line_segment([p(10.0, 2.5), p(12.8, 2.5)], cur);
            painter.line_segment([p(10.0, 13.5), p(12.8, 13.5)], cur);
        }
        IconKind::Copy => {
            painter.rect(
                r(2.2, 2.2, 10.2, 11.2),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, paper_edge),
                StrokeKind::Inside,
            );
            painter.rect(
                r(5.8, 4.8, 13.8, 13.8),
                CornerRadius::same(1),
                Color32::from_rgb(236, 246, 255),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
        }
        IconKind::Move => {
            painter.rect(
                r(2.0, 4.0, 8.0, 12.0),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, paper_edge),
                StrokeKind::Inside,
            );
            let head = vec![p(14.5, 8.0), p(10.2, 4.2), p(10.2, 11.8)];
            painter.add(Shape::convex_polygon(head, blue, Stroke::NONE));
            painter.rect_filled(r(7.0, 6.6, 10.6, 9.4), CornerRadius::ZERO, blue);
        }
        IconKind::Duplicate => {
            painter.rect(
                r(1.8, 1.8, 9.4, 10.6),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, paper_edge),
                StrokeKind::Inside,
            );
            painter.rect(
                r(4.6, 4.0, 12.2, 12.8),
                CornerRadius::same(1),
                Color32::from_rgb(236, 246, 255),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            draw_plus_badge(painter, &p, sw, 12.0, 12.0, green);
        }
        IconKind::NewFolder => {
            paint_icon(painter, rect, IconKind::Folder);
            draw_plus_badge(painter, &p, sw, 12.0, 11.8, green);
        }
        IconKind::NewFile => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            draw_plus_badge(painter, &p, sw, 12.0, 11.8, green);
        }
        IconKind::NewSymlink => {
            paint_icon(painter, rect, IconKind::GenerateUrl);
            draw_plus_badge(painter, &p, sw, 12.2, 12.0, green);
        }
        IconKind::Delete => {
            let st = Stroke::new(sw * 2.2, red);
            painter.line_segment([p(3.5, 3.5), p(12.5, 12.5)], st);
            painter.line_segment([p(12.5, 3.5), p(3.5, 12.5)], st);
        }
        IconKind::Properties => {
            draw_page(painter, &p, &r, sw, paper, paper_edge);
            painter.circle_filled(p(5.2, 6.5), 0.9 * sw, blue);
            painter.line_segment([p(7.2, 6.5), p(11.2, 6.5)], Stroke::new(sw * 1.1, gray_dark));
            painter.circle_filled(p(5.2, 9.5), 0.9 * sw, blue);
            painter.line_segment([p(7.2, 9.5), p(11.2, 9.5)], Stroke::new(sw * 1.1, gray_dark));
            painter.circle_filled(p(5.2, 12.2), 0.9 * sw, blue);
            painter.line_segment(
                [p(7.2, 12.2), p(10.0, 12.2)],
                Stroke::new(sw * 1.1, gray_dark),
            );
        }
        IconKind::Clipboard => {
            // Warm brown board + white sheet + metal clip
            painter.rect(
                r(2.6, 2.8, 13.4, 14.4),
                CornerRadius::same(1),
                Color32::from_rgb(178, 124, 68),
                Stroke::new(sw, Color32::from_rgb(118, 76, 36)),
                StrokeKind::Inside,
            );
            painter.rect(
                r(4.4, 5.0, 11.6, 12.8),
                CornerRadius::ZERO,
                paper,
                Stroke::new(sw * 0.7, paper_edge),
                StrokeKind::Inside,
            );
            painter.line_segment([p(5.6, 7.6), p(10.4, 7.6)], Stroke::new(sw * 0.9, gray));
            painter.line_segment([p(5.6, 9.8), p(9.6, 9.8)], Stroke::new(sw * 0.9, gray));
            painter.rect(
                r(5.4, 1.5, 10.6, 4.4),
                CornerRadius::same(1),
                Color32::from_rgb(196, 204, 212),
                Stroke::new(sw * 0.9, gray_dark),
                StrokeKind::Inside,
            );
        }
        IconKind::ExternalOpen => {
            let st = Stroke::new(sw * 1.3, gray_dark);
            painter.line_segment([p(7.5, 4.4), p(2.4, 4.4)], st);
            painter.line_segment([p(2.4, 4.4), p(2.4, 13.6)], st);
            painter.line_segment([p(2.4, 13.6), p(11.6, 13.6)], st);
            painter.line_segment([p(11.6, 13.6), p(11.6, 8.5)], st);
            let arrow = Stroke::new(sw * 1.5, blue);
            painter.line_segment([p(7.0, 9.0), p(13.6, 2.4)], arrow);
            painter.line_segment([p(9.6, 2.4), p(13.6, 2.4)], arrow);
            painter.line_segment([p(13.6, 2.4), p(13.6, 6.4)], arrow);
        }
        IconKind::Save => {
            // Classic blue floppy disk
            let body = vec![
                p(2.0, 2.0),
                p(11.8, 2.0),
                p(14.0, 4.2),
                p(14.0, 14.0),
                p(2.0, 14.0),
            ];
            painter.add(Shape::convex_polygon(
                body,
                blue,
                Stroke::new(sw, blue_dark),
            ));
            // Metal shutter on top
            painter.rect(
                r(4.6, 2.2, 10.6, 6.2),
                CornerRadius::ZERO,
                Color32::from_rgb(218, 224, 232),
                Stroke::new(sw * 0.8, gray_dark),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(8.2, 3.0, 9.6, 5.4), CornerRadius::ZERO, blue_dark);
            // White label on bottom
            painter.rect(
                r(4.0, 8.2, 12.0, 13.6),
                CornerRadius::ZERO,
                paper,
                Stroke::new(sw * 0.7, blue_dark),
                StrokeKind::Inside,
            );
            painter.line_segment(
                [p(5.2, 10.0), p(10.8, 10.0)],
                Stroke::new(sw * 0.8, blue_light),
            );
            painter.line_segment(
                [p(5.2, 11.8), p(9.6, 11.8)],
                Stroke::new(sw * 0.8, paper_edge),
            );
        }

        // ── Navigation & View ────────────────────────────────────────────
        IconKind::Refresh => {
            // Two crisp curved green arrows with arrowheads
            let arc_stroke_top = Stroke::new(sw * 1.55, green);
            let arc_stroke_bot = Stroke::new(sw * 1.55, green_dark);
            draw_arc(painter, &p, 8.0, 8.0, 4.8, -148.0, -22.0, 7, arc_stroke_top);
            let head_top = vec![p(13.8, 7.6), p(10.2, 5.8), p(13.4, 3.4)];
            painter.add(Shape::convex_polygon(head_top, green, Stroke::NONE));

            draw_arc(painter, &p, 8.0, 8.0, 4.8, 32.0, 158.0, 7, arc_stroke_bot);
            let head_bot = vec![p(2.2, 8.4), p(5.8, 10.2), p(2.6, 12.6)];
            painter.add(Shape::convex_polygon(head_bot, green_dark, Stroke::NONE));
        }
        IconKind::Home => {
            let roof = vec![p(8.0, 2.2), p(14.5, 8.0), p(1.5, 8.0)];
            painter.add(Shape::convex_polygon(roof, blue, Stroke::NONE));
            painter.rect(
                r(3.5, 7.8, 12.5, 13.8),
                CornerRadius::ZERO,
                Color32::from_rgb(232, 238, 246),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(6.8, 10.0, 9.2, 13.6), CornerRadius::ZERO, blue);
        }
        IconKind::Back => {
            let head = vec![p(2.5, 8.0), p(8.2, 3.0), p(8.2, 13.0)];
            painter.add(Shape::convex_polygon(head, blue, Stroke::NONE));
            painter.rect_filled(r(7.8, 6.0, 13.8, 10.0), CornerRadius::ZERO, blue);
        }
        IconKind::Forward => {
            let head = vec![p(13.5, 8.0), p(7.8, 3.0), p(7.8, 13.0)];
            painter.add(Shape::convex_polygon(head, blue, Stroke::NONE));
            painter.rect_filled(r(2.2, 6.0, 8.2, 10.0), CornerRadius::ZERO, blue);
        }
        IconKind::Bookmark => {
            let gold = Color32::from_rgb(245, 192, 36);
            let gold_edge = Color32::from_rgb(186, 132, 12);
            let t1 = vec![p(8.0, 1.8), p(13.4, 13.2), p(2.6, 13.2)];
            let t2 = vec![p(1.8, 6.0), p(14.2, 6.0), p(8.0, 13.6)];
            painter.add(Shape::convex_polygon(
                t1,
                gold,
                Stroke::new(sw * 0.7, gold_edge),
            ));
            painter.add(Shape::convex_polygon(
                t2,
                gold,
                Stroke::new(sw * 0.7, gold_edge),
            ));
            painter.circle_filled(p(8.0, 8.6), 2.5 * sw, gold);
        }
        IconKind::Commander => {
            painter.rect(
                r(1.8, 2.5, 14.2, 13.5),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(2.0, 2.7, 14.0, 5.2), CornerRadius::ZERO, blue);
            painter.line_segment([p(8.0, 5.2), p(8.0, 13.2)], Stroke::new(sw * 1.2, blue));
        }
        IconKind::Explorer => {
            painter.rect(
                r(1.8, 2.5, 14.2, 13.5),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(2.0, 2.7, 14.0, 5.2), CornerRadius::ZERO, blue_light);
            painter.line_segment(
                [p(5.8, 5.2), p(5.8, 13.2)],
                Stroke::new(sw, paper_edge),
            );
        }

        // ── Selection / Mark ─────────────────────────────────────────────
        IconKind::SelectAll => {
            painter.rect(
                r(2.0, 2.0, 10.6, 10.6),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect(
                r(5.2, 5.2, 13.8, 13.8),
                CornerRadius::same(1),
                Color32::from_rgb(232, 245, 255),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            let chk = Stroke::new(sw * 1.35, green);
            painter.line_segment([p(7.0, 9.6), p(8.8, 11.4)], chk);
            painter.line_segment([p(8.8, 11.4), p(12.2, 7.2)], chk);
        }
        IconKind::UnselectAll => {
            painter.rect(
                r(2.0, 2.0, 10.6, 10.6),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, paper_edge),
                StrokeKind::Inside,
            );
            painter.rect(
                r(5.2, 5.2, 13.8, 13.8),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, gray),
                StrokeKind::Inside,
            );
        }
        IconKind::InvertSelection => {
            painter.rect(
                r(2.2, 2.2, 13.8, 13.8),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            let half = vec![p(2.4, 2.4), p(13.6, 2.4), p(2.4, 13.6)];
            painter.add(Shape::convex_polygon(half, blue, Stroke::NONE));
            painter.rect_stroke(
                r(2.2, 2.2, 13.8, 13.8),
                CornerRadius::same(1),
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
        }
        IconKind::SelectMask => {
            // Crisp blue funnel/filter + green check badge
            let top = vec![p(1.6, 2.2), p(13.6, 2.2), p(9.2, 7.6), p(6.0, 7.6)];
            painter.add(Shape::convex_polygon(
                top,
                blue_light,
                Stroke::new(sw * 0.9, blue_dark),
            ));
            painter.rect(
                r(6.2, 7.4, 9.0, 13.2),
                CornerRadius::ZERO,
                blue,
                Stroke::new(sw * 0.85, blue_dark),
                StrokeKind::Inside,
            );
            painter.circle_filled(p(12.2, 12.2), 3.3 * sw, green);
            painter.circle_stroke(p(12.2, 12.2), 3.3 * sw, Stroke::new(sw * 0.7, green_dark));
            let chk = Stroke::new(sw * 1.25, Color32::WHITE);
            painter.line_segment([p(10.5, 12.3), p(11.7, 13.5)], chk);
            painter.line_segment([p(11.7, 13.5), p(13.9, 10.9)], chk);
        }

        // ── Commands & Tools ─────────────────────────────────────────────
        IconKind::Sync => {
            painter.rect_filled(r(2.5, 4.4, 10.0, 6.6), CornerRadius::ZERO, green);
            let rhead = vec![p(14.0, 5.5), p(9.5, 2.2), p(9.5, 8.8)];
            painter.add(Shape::convex_polygon(rhead, green, Stroke::NONE));

            painter.rect_filled(r(6.0, 9.4, 13.5, 11.6), CornerRadius::ZERO, blue);
            let lhead = vec![p(2.0, 10.5), p(6.5, 7.2), p(6.5, 13.8)];
            painter.add(Shape::convex_polygon(lhead, blue, Stroke::NONE));
        }
        IconKind::KeepUpToDate => {
            paint_icon(painter, rect, IconKind::Sync);
            painter.circle_filled(p(12.2, 12.2), 3.0 * sw, Color32::from_rgb(245, 166, 35));
            painter.line_segment(
                [p(12.2, 10.5), p(12.2, 12.3)],
                Stroke::new(sw, Color32::WHITE),
            );
            painter.line_segment(
                [p(12.2, 12.3), p(13.5, 12.9)],
                Stroke::new(sw, Color32::WHITE),
            );
        }
        IconKind::Compare => {
            // Two side-by-side panes
            painter.rect(
                r(1.4, 2.2, 7.2, 13.8),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(1.6, 2.4, 7.0, 4.4), CornerRadius::ZERO, blue_light);
            painter.rect(
                r(8.8, 2.2, 14.6, 13.8),
                CornerRadius::same(1),
                paper,
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            painter.rect_filled(r(9.0, 2.4, 14.4, 4.4), CornerRadius::ZERO, blue_light);
            // Opposing green (right) and blue (left) compare arrows
            painter.rect_filled(r(3.4, 6.2, 9.8, 7.6), CornerRadius::ZERO, green);
            let rhead = vec![p(12.8, 6.9), p(9.5, 4.8), p(9.5, 9.0)];
            painter.add(Shape::convex_polygon(rhead, green, Stroke::NONE));
            painter.rect_filled(r(6.2, 10.0, 12.6, 11.4), CornerRadius::ZERO, blue);
            let lhead = vec![p(3.2, 10.7), p(6.5, 8.6), p(6.5, 12.8)];
            painter.add(Shape::convex_polygon(lhead, blue, Stroke::NONE));
        }
        IconKind::SyncBrowse => {
            // Back folder (top-left)
            painter.rect_filled(r(1.5, 1.8, 5.4, 3.8), CornerRadius::same(1), folder_dark);
            painter.rect(
                r(1.5, 3.2, 10.2, 9.6),
                CornerRadius::same(1),
                folder_fill,
                Stroke::new(sw * 0.9, folder_border),
                StrokeKind::Inside,
            );
            // Front folder (bottom-right)
            painter.rect_filled(r(5.8, 6.2, 9.7, 8.2), CornerRadius::same(1), folder_dark);
            painter.rect(
                r(5.8, 7.6, 14.5, 14.0),
                CornerRadius::same(1),
                folder_fill,
                Stroke::new(sw * 0.9, folder_border),
                StrokeKind::Inside,
            );
            // Blue linked sync-arrow badge
            painter.circle_filled(p(12.0, 4.4), 3.3 * sw, blue);
            painter.circle_stroke(p(12.0, 4.4), 3.3 * sw, Stroke::new(sw * 0.7, blue_dark));
            let w = Stroke::new(sw * 1.05, Color32::WHITE);
            painter.line_segment([p(10.0, 3.6), p(13.6, 3.6)], w);
            painter.line_segment([p(12.6, 2.6), p(13.8, 3.6)], w);
            painter.line_segment([p(14.0, 5.4), p(10.4, 5.4)], w);
            painter.line_segment([p(11.4, 6.4), p(10.2, 5.4)], w);
        }
        IconKind::Find => {
            painter.circle_filled(p(6.8, 6.8), 4.0 * sw, Color32::from_rgb(220, 240, 255));
            painter.circle_stroke(p(6.8, 6.8), 4.2 * sw, Stroke::new(sw * 1.5, blue));
            painter.line_segment(
                [p(9.9, 9.9), p(13.8, 13.8)],
                Stroke::new(sw * 2.2, gray_dark),
            );
        }
        IconKind::Console => {
            painter.rect(
                r(1.5, 2.5, 14.5, 13.5),
                CornerRadius::same(1),
                Color32::from_rgb(30, 34, 40),
                Stroke::new(sw, gray),
                StrokeKind::Inside,
            );
            let st = Stroke::new(sw * 1.3, Color32::from_rgb(106, 224, 126));
            painter.line_segment([p(3.6, 5.5), p(6.4, 7.8)], st);
            painter.line_segment([p(6.4, 7.8), p(3.6, 10.1)], st);
            painter.line_segment([p(7.5, 10.2), p(11.8, 10.2)], st);
        }
        IconKind::TerminalSsh => {
            // Dark navy terminal window with bright cyan >_ prompt and yellow key/bolt accent
            painter.rect(
                r(1.4, 2.2, 14.6, 13.8),
                CornerRadius::same(1),
                Color32::from_rgb(16, 28, 52),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect_filled(
                r(1.6, 2.4, 14.4, 4.4),
                CornerRadius::ZERO,
                Color32::from_rgb(28, 52, 92),
            );
            let cyan = Stroke::new(sw * 1.3, Color32::from_rgb(72, 228, 248));
            painter.line_segment([p(3.2, 6.0), p(5.8, 8.0)], cyan);
            painter.line_segment([p(5.8, 8.0), p(3.2, 10.0)], cyan);
            painter.line_segment([p(6.4, 10.2), p(9.4, 10.2)], cyan);
            // Tiny yellow key/bolt accent at bottom-right
            let bolt1 = vec![p(12.2, 6.4), p(10.0, 10.2), p(12.0, 10.2)];
            let bolt2 = vec![p(11.6, 9.6), p(13.6, 9.6), p(10.8, 13.4)];
            painter.add(Shape::convex_polygon(bolt1, amber, Stroke::NONE));
            painter.add(Shape::convex_polygon(bolt2, amber, Stroke::NONE));
        }
        IconKind::CustomCmd => {
            // Blue script badge + crisp amber/gold lightning bolt
            painter.rect(
                r(1.8, 2.0, 13.8, 14.0),
                CornerRadius::same(2),
                blue,
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            let hint = Stroke::new(sw * 0.85, blue_light);
            painter.line_segment([p(3.4, 4.4), p(8.2, 4.4)], hint);
            painter.line_segment([p(3.4, 11.8), p(7.0, 11.8)], hint);
            let bolt_top = vec![p(9.6, 3.0), p(5.2, 8.6), p(9.0, 8.6)];
            let bolt_bot = vec![p(7.6, 8.0), p(11.8, 8.0), p(6.8, 13.4)];
            painter.add(Shape::convex_polygon(
                bolt_top,
                amber,
                Stroke::new(sw * 0.5, amber_dark),
            ));
            painter.add(Shape::convex_polygon(
                bolt_bot,
                amber,
                Stroke::new(sw * 0.5, amber_dark),
            ));
        }
        IconKind::Checksum => {
            let shield = vec![
                p(8.0, 1.6),
                p(13.6, 3.6),
                p(13.0, 9.6),
                p(8.0, 14.4),
                p(3.0, 9.6),
                p(2.4, 3.6),
            ];
            painter.add(Shape::convex_polygon(
                shield,
                teal,
                Stroke::new(sw, Color32::from_rgb(0, 90, 108)),
            ));
            let h = Stroke::new(sw * 1.15, Color32::WHITE);
            painter.line_segment([p(6.6, 5.0), p(5.9, 10.8)], h);
            painter.line_segment([p(9.9, 5.0), p(9.2, 10.8)], h);
            painter.line_segment([p(4.8, 6.8), p(11.2, 6.8)], h);
            painter.line_segment([p(4.6, 9.1), p(11.0, 9.1)], h);
        }
        IconKind::TransferSettings => {
            let track = Stroke::new(sw * 1.2, gray);
            for (y, kx) in [(4.0, 5.4), (8.0, 10.8), (12.0, 6.8)] {
                painter.line_segment([p(2.2, y), p(13.8, y)], track);
                painter.circle_filled(p(kx, y), 1.8 * sw, blue);
                painter.circle_stroke(p(kx, y), 1.8 * sw, Stroke::new(sw * 0.8, blue_dark));
            }
        }
        IconKind::GenerateUrl => {
            // Interlocking chain link
            let st1 = Stroke::new(sw * 1.6, blue);
            let st2 = Stroke::new(sw * 1.6, blue_light);
            painter.rect_stroke(
                r(2.0, 7.6, 8.6, 13.2),
                CornerRadius::same(3),
                st1,
                StrokeKind::Inside,
            );
            painter.rect_stroke(
                r(7.4, 2.8, 14.0, 8.4),
                CornerRadius::same(3),
                st2,
                StrokeKind::Inside,
            );
            painter.line_segment(
                [p(6.2, 9.8), p(9.8, 6.2)],
                Stroke::new(sw * 1.5, blue_dark),
            );
        }
        IconKind::Import => {
            // Tray at bottom + green down arrow
            let tray = Stroke::new(sw * 1.5, gray_dark);
            painter.line_segment([p(2.4, 9.2), p(2.4, 13.6)], tray);
            painter.line_segment([p(2.4, 13.6), p(13.6, 13.6)], tray);
            painter.line_segment([p(13.6, 13.6), p(13.6, 9.2)], tray);
            painter.rect_filled(r(6.6, 2.0, 9.4, 7.4), CornerRadius::ZERO, green);
            let head = vec![p(8.0, 11.4), p(4.4, 7.2), p(11.6, 7.2)];
            painter.add(Shape::convex_polygon(head, green, Stroke::NONE));
        }
        IconKind::Cleanup => {
            // Angled broom in teal/amber + sparkle accent
            painter.line_segment(
                [p(13.4, 2.2), p(7.6, 8.0)],
                Stroke::new(sw * 1.8, teal),
            );
            let collar = vec![p(5.8, 6.6), p(9.4, 10.2), p(8.2, 11.4), p(4.6, 7.8)];
            painter.add(Shape::convex_polygon(
                collar,
                Color32::from_rgb(0, 104, 122),
                Stroke::NONE,
            ));
            let bristles = vec![p(4.6, 7.8), p(8.2, 11.4), p(5.0, 14.2), p(1.8, 11.0)];
            painter.add(Shape::convex_polygon(
                bristles,
                amber,
                Stroke::new(sw * 0.85, amber_dark),
            ));
            painter.line_segment([p(3.2, 12.2), p(5.6, 9.8)], Stroke::new(sw * 0.8, amber_dark));
            painter.line_segment([p(4.4, 13.2), p(6.8, 10.8)], Stroke::new(sw * 0.8, amber_dark));
            // Crisp sparkle at top-left
            let sp = Stroke::new(sw * 1.1, teal);
            painter.line_segment([p(3.8, 2.2), p(3.8, 5.4)], sp);
            painter.line_segment([p(2.2, 3.8), p(5.4, 3.8)], sp);
            painter.circle_filled(p(12.8, 11.6), 0.9 * sw, amber);
        }
        IconKind::ServerInfo => {
            // Server rack + bright blue 'i' badge at bottom-right
            painter.rect(
                r(2.0, 1.8, 11.8, 5.8),
                CornerRadius::same(1),
                Color32::from_rgb(218, 228, 240),
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            painter.rect(
                r(2.0, 6.8, 11.8, 10.8),
                CornerRadius::same(1),
                Color32::from_rgb(218, 228, 240),
                Stroke::new(sw, blue_dark),
                StrokeKind::Inside,
            );
            painter.circle_filled(p(4.0, 3.8), 0.85 * sw, green);
            painter.circle_filled(p(4.0, 8.8), 0.85 * sw, green);
            painter.line_segment([p(6.2, 3.8), p(10.0, 3.8)], Stroke::new(sw * 0.9, gray));
            painter.line_segment([p(6.2, 8.8), p(9.2, 8.8)], Stroke::new(sw * 0.9, gray));
            // Blue 'i' badge
            painter.circle_filled(p(11.8, 11.8), 3.6 * sw, blue);
            painter.circle_stroke(p(11.8, 11.8), 3.6 * sw, Stroke::new(sw * 0.7, Color32::WHITE));
            painter.circle_filled(p(11.8, 9.9), 0.65 * sw, Color32::WHITE);
            painter.rect_filled(r(11.2, 11.1, 12.4, 14.0), CornerRadius::ZERO, Color32::WHITE);
        }

        // ── Session / Security / Protocols / Advanced Categories ─────────
        IconKind::Site => {
            painter.rect(
                r(3.0, 2.0, 13.0, 6.0),
                CornerRadius::same(1),
                Color32::from_rgb(218, 228, 240),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect(
                r(3.0, 7.2, 13.0, 11.2),
                CornerRadius::same(1),
                Color32::from_rgb(218, 228, 240),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.circle_filled(p(5.0, 4.0), 0.9 * sw, green);
            painter.circle_filled(p(5.0, 9.2), 0.9 * sw, green);
            painter.line_segment(
                [p(8.0, 11.2), p(8.0, 13.6)],
                Stroke::new(sw * 1.2, gray_dark),
            );
            painter.line_segment(
                [p(4.0, 13.6), p(12.0, 13.6)],
                Stroke::new(sw * 1.2, gray_dark),
            );
        }
        IconKind::Connect => {
            painter.circle_filled(p(8.0, 8.0), 5.6 * sw, green);
            let bolt = [p(9.2, 3.5), p(5.2, 8.6), p(8.2, 8.6), p(6.8, 12.6)];
            let w = Stroke::new(sw * 1.4, Color32::WHITE);
            painter.line_segment([bolt[0], bolt[1]], w);
            painter.line_segment([bolt[1], bolt[2]], w);
            painter.line_segment([bolt[2], bolt[3]], w);
        }
        IconKind::Disconnect => {
            painter.circle_filled(p(8.0, 8.0), 5.6 * sw, red);
            let w = Stroke::new(sw * 1.7, Color32::WHITE);
            painter.line_segment([p(5.2, 5.2), p(10.8, 10.8)], w);
            painter.line_segment([p(10.8, 5.2), p(5.2, 10.8)], w);
        }
        IconKind::Settings => {
            // Unmistakable 8-tooth mechanical gear with inner hub hole
            let gear_fill = Color32::from_rgb(120, 130, 142);
            let gear_edge = gray_dark;
            let r_in = 3.8;
            let r_out = 6.9;
            let hw = 1.2;
            for k in 0..8 {
                let ang = (k as f32) * FRAC_PI_4;
                let ca = ang.cos();
                let sa = ang.sin();
                let tx = -sa * hw;
                let ty = ca * hw;
                let tooth = vec![
                    p(8.0 + ca * r_in + tx, 8.0 + sa * r_in + ty),
                    p(8.0 + ca * r_out + tx * 0.8, 8.0 + sa * r_out + ty * 0.8),
                    p(8.0 + ca * r_out - tx * 0.8, 8.0 + sa * r_out - ty * 0.8),
                    p(8.0 + ca * r_in - tx, 8.0 + sa * r_in - ty),
                ];
                painter.add(Shape::convex_polygon(
                    tooth,
                    gear_fill,
                    Stroke::new(sw * 0.65, gear_edge),
                ));
            }
            painter.circle_filled(p(8.0, 8.0), 4.7 * sw, gear_fill);
            painter.circle_stroke(p(8.0, 8.0), 4.7 * sw, Stroke::new(sw * 0.85, gear_edge));
            painter.circle_filled(p(8.0, 8.0), 2.1 * sw, Color32::from_rgb(242, 245, 248));
            painter.circle_stroke(p(8.0, 8.0), 2.1 * sw, Stroke::new(sw * 0.9, gear_edge));
        }
        IconKind::Key => {
            // Golden SSH key with bow, blade & teeth
            painter.circle_filled(p(5.2, 8.0), 3.2 * sw, amber);
            painter.circle_stroke(p(5.2, 8.0), 3.2 * sw, Stroke::new(sw, amber_dark));
            painter.circle_filled(p(5.2, 8.0), 1.2 * sw, paper);
            painter.rect(
                r(7.8, 6.8, 14.5, 9.2),
                CornerRadius::ZERO,
                amber,
                Stroke::new(sw * 0.85, amber_dark),
                StrokeKind::Inside,
            );
            painter.rect(
                r(10.6, 9.0, 12.0, 11.4),
                CornerRadius::ZERO,
                amber,
                Stroke::new(sw * 0.8, amber_dark),
                StrokeKind::Inside,
            );
            painter.rect(
                r(12.8, 9.0, 14.2, 12.0),
                CornerRadius::ZERO,
                amber,
                Stroke::new(sw * 0.8, amber_dark),
                StrokeKind::Inside,
            );
        }
        IconKind::Proxy => {
            // Blue network globe with meridians
            painter.circle_filled(p(8.0, 8.0), 5.8 * sw, Color32::from_rgb(218, 240, 255));
            painter.circle_stroke(p(8.0, 8.0), 5.8 * sw, Stroke::new(sw * 1.15, blue));
            let line = Stroke::new(sw * 0.9, blue);
            painter.line_segment([p(2.4, 8.0), p(13.6, 8.0)], line);
            painter.line_segment([p(3.5, 5.2), p(12.5, 5.2)], line);
            painter.line_segment([p(3.5, 10.8), p(12.5, 10.8)], line);
            painter.line_segment([p(8.0, 2.2), p(8.0, 13.8)], line);
            draw_ellipse_meridian(painter, &p, 8.0, 8.0, 2.8, 5.7, line);
        }
        IconKind::Tunnel => {
            // Two endpoints bridged by an arched SSH tunnel
            draw_arc(
                painter,
                &p,
                8.0,
                9.0,
                4.8,
                180.0,
                360.0,
                10,
                Stroke::new(sw * 1.9, teal),
            );
            painter.rect(
                r(1.5, 8.4, 5.4, 13.8),
                CornerRadius::same(1),
                Color32::from_rgb(218, 228, 240),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.rect(
                r(10.6, 8.4, 14.5, 13.8),
                CornerRadius::same(1),
                Color32::from_rgb(218, 228, 240),
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.circle_filled(p(3.4, 10.5), 0.75 * sw, green);
            painter.circle_filled(p(12.6, 10.5), 0.75 * sw, green);
        }
        IconKind::Lock => {
            painter.circle_stroke(p(8.0, 5.5), 3.0 * sw, Stroke::new(sw * 1.5, gray_dark));
            painter.rect(
                r(3.2, 6.8, 12.8, 14.0),
                CornerRadius::same(1),
                Color32::from_rgb(240, 192, 60),
                Stroke::new(sw, folder_border),
                StrokeKind::Inside,
            );
            painter.circle_filled(p(8.0, 10.2), 1.2 * sw, gray_dark);
        }
        IconKind::Cloud => {
            // Sky-blue / S3 orange cloud
            let cloud_fill = Color32::from_rgb(104, 186, 244);
            let cloud_edge = Color32::from_rgb(222, 126, 24);
            painter.circle_filled(p(5.2, 9.6), 2.9 * sw, cloud_fill);
            painter.circle_filled(p(8.2, 7.0), 3.4 * sw, cloud_fill);
            painter.circle_filled(p(11.4, 9.8), 2.6 * sw, cloud_fill);
            painter.rect_filled(r(5.0, 9.2, 11.4, 12.4), CornerRadius::ZERO, cloud_fill);
            painter.line_segment(
                [p(4.4, 12.4), p(12.0, 12.4)],
                Stroke::new(sw * 1.2, cloud_edge),
            );
            draw_arc(
                painter,
                &p,
                8.2,
                7.0,
                3.4,
                -150.0,
                -25.0,
                7,
                Stroke::new(sw, cloud_edge),
            );
        }

        // ── Queue & Lifecycle ────────────────────────────────────────────
        IconKind::Pause => {
            painter.rect_filled(r(4.0, 3.0, 6.8, 13.0), CornerRadius::same(1), blue);
            painter.rect_filled(r(9.2, 3.0, 12.0, 13.0), CornerRadius::same(1), blue);
        }
        IconKind::Play => {
            let tri = vec![p(4.5, 2.8), p(13.2, 8.0), p(4.5, 13.2)];
            painter.add(Shape::convex_polygon(tri, green, Stroke::NONE));
        }
        IconKind::Stop => {
            painter.rect_filled(r(3.5, 3.5, 12.5, 12.5), CornerRadius::same(1), red);
        }
        IconKind::Retry => {
            let orange = Color32::from_rgb(230, 118, 22);
            draw_arc(
                painter,
                &p,
                8.0,
                8.0,
                4.8,
                -120.0,
                165.0,
                12,
                Stroke::new(sw * 1.75, orange),
            );
            let head = vec![p(13.6, 6.2), p(9.2, 5.2), p(12.2, 1.8)];
            painter.add(Shape::convex_polygon(head, orange, Stroke::NONE));
        }
        IconKind::ArrowUp => {
            let tri = vec![p(8.0, 3.2), p(13.2, 11.8), p(2.8, 11.8)];
            painter.add(Shape::convex_polygon(
                tri,
                blue,
                Stroke::new(sw * 0.8, blue_dark),
            ));
        }
        IconKind::ArrowDown => {
            let tri = vec![p(2.8, 4.2), p(13.2, 4.2), p(8.0, 12.8)];
            painter.add(Shape::convex_polygon(
                tri,
                blue,
                Stroke::new(sw * 0.8, blue_dark),
            ));
        }
        IconKind::TabNew => {
            painter.rect(
                r(1.8, 3.6, 12.2, 11.4),
                CornerRadius::same(2),
                paper,
                Stroke::new(sw, blue),
                StrokeKind::Inside,
            );
            painter.line_segment([p(1.2, 11.4), p(14.6, 11.4)], Stroke::new(sw, blue));
            draw_plus_badge(painter, &p, sw, 12.2, 11.4, green);
        }
        IconKind::TabClose => {
            painter.rect(
                r(1.8, 3.6, 12.2, 11.4),
                CornerRadius::same(2),
                paper,
                Stroke::new(sw, gray),
                StrokeKind::Inside,
            );
            painter.line_segment([p(1.2, 11.4), p(14.6, 11.4)], Stroke::new(sw, gray));
            painter.circle_filled(p(12.2, 11.4), 3.1 * sw, red);
            let w = Stroke::new(sw * 1.25, Color32::WHITE);
            painter.line_segment([p(10.8, 10.0), p(13.6, 12.8)], w);
            painter.line_segment([p(13.6, 10.0), p(10.8, 12.8)], w);
        }
        IconKind::Quit => {
            // Door frame + red exit arrow
            let door = Stroke::new(sw * 1.4, gray_dark);
            painter.line_segment([p(9.2, 2.4), p(2.4, 2.4)], door);
            painter.line_segment([p(2.4, 2.4), p(2.4, 13.6)], door);
            painter.line_segment([p(2.4, 13.6), p(9.2, 13.6)], door);
            painter.rect_filled(r(6.2, 6.8, 11.4, 9.2), CornerRadius::ZERO, red);
            let head = vec![p(14.6, 8.0), p(10.8, 4.6), p(10.8, 11.4)];
            painter.add(Shape::convex_polygon(head, red, Stroke::NONE));
        }

        // ── Misc / Preferences ───────────────────────────────────────────
        IconKind::ThemeLight => {
            painter.circle_filled(p(8.0, 8.0), 3.1 * sw, amber);
            painter.circle_stroke(p(8.0, 8.0), 3.1 * sw, Stroke::new(sw * 0.9, amber_dark));
            let ray = Stroke::new(sw * 1.2, amber_dark);
            for k in 0..8 {
                let ang = (k as f32) * FRAC_PI_4;
                let ca = ang.cos();
                let sa = ang.sin();
                painter.line_segment(
                    [p(8.0 + ca * 4.5, 8.0 + sa * 4.5), p(8.0 + ca * 6.8, 8.0 + sa * 6.8)],
                    ray,
                );
            }
        }
        IconKind::ThemeDark => {
            // Crisp crescent moon (tapered circles along arc — works on any background)
            let moon = Color32::from_rgb(236, 192, 66);
            let samples: [(f32, f32); 9] = [
                (55.0, 0.85),
                (82.0, 1.35),
                (112.0, 1.75),
                (142.0, 2.05),
                (172.0, 2.15),
                (202.0, 2.05),
                (232.0, 1.75),
                (260.0, 1.30),
                (285.0, 0.85),
            ];
            for (deg, rad) in samples {
                let a = deg * PI / 180.0;
                painter.circle_filled(p(8.6 + 4.1 * a.cos(), 8.0 + 4.1 * a.sin()), rad * sw, moon);
            }
        }
        IconKind::Language => {
            // Blue globe + 'A' badge
            painter.circle_filled(p(6.4, 6.8), 4.6 * sw, Color32::from_rgb(218, 240, 255));
            painter.circle_stroke(p(6.4, 6.8), 4.6 * sw, Stroke::new(sw, blue));
            let gl = Stroke::new(sw * 0.8, blue);
            painter.line_segment([p(2.0, 6.8), p(10.8, 6.8)], gl);
            painter.line_segment([p(6.4, 2.2), p(6.4, 11.4)], gl);
            draw_ellipse_meridian(painter, &p, 6.4, 6.8, 2.2, 4.5, gl);

            painter.rect(
                r(8.4, 8.0, 14.8, 14.6),
                CornerRadius::same(1),
                blue,
                Stroke::new(sw * 0.8, blue_dark),
                StrokeKind::Inside,
            );
            let a_st = Stroke::new(sw * 1.05, Color32::WHITE);
            painter.line_segment([p(10.0, 13.2), p(11.6, 9.3)], a_st);
            painter.line_segment([p(11.6, 9.3), p(13.2, 13.2)], a_st);
            painter.line_segment([p(10.5, 12.1), p(12.7, 12.1)], a_st);
        }
        IconKind::Warning => {
            let tri = vec![p(8.0, 1.8), p(14.6, 13.6), p(1.4, 13.6)];
            painter.add(Shape::convex_polygon(
                tri,
                amber,
                Stroke::new(sw * 1.1, amber_dark),
            ));
            painter.rect_filled(r(7.2, 5.4, 8.8, 9.8), CornerRadius::ZERO, Color32::from_rgb(48, 32, 0));
            painter.circle_filled(p(8.0, 11.6), 0.95 * sw, Color32::from_rgb(48, 32, 0));
        }
        IconKind::Info => {
            painter.circle_filled(p(8.0, 8.0), 6.0 * sw, blue);
            painter.circle_filled(p(8.0, 4.8), 1.0 * sw, Color32::WHITE);
            painter.rect_filled(r(7.2, 6.8, 8.8, 12.0), CornerRadius::ZERO, Color32::WHITE);
        }
        IconKind::Check => {
            painter.circle_filled(p(8.0, 8.0), 6.2 * sw, green);
            painter.circle_stroke(p(8.0, 8.0), 6.2 * sw, Stroke::new(sw, green_dark));
            let chk = Stroke::new(sw * 1.65, Color32::WHITE);
            painter.line_segment([p(4.6, 8.2), p(7.0, 10.6)], chk);
            painter.line_segment([p(7.0, 10.6), p(11.6, 5.4)], chk);
        }
    }
}

fn draw_page(
    painter: &Painter,
    p: &impl Fn(f32, f32) -> Pos2,
    r: &impl Fn(f32, f32, f32, f32) -> Rect,
    sw: f32,
    fill: Color32,
    edge: Color32,
) {
    painter.rect(
        r(3.0, 1.8, 13.0, 14.2),
        CornerRadius::same(1),
        fill,
        Stroke::new(sw, edge),
        StrokeKind::Inside,
    );
    let ear = vec![p(9.6, 1.8), p(13.0, 5.2), p(9.6, 5.2)];
    painter.add(Shape::convex_polygon(
        ear,
        Color32::from_rgb(220, 226, 232),
        Stroke::new(sw * 0.8, edge),
    ));
}

fn draw_plus_badge(
    painter: &Painter,
    p: &impl Fn(f32, f32) -> Pos2,
    sw: f32,
    cx: f32,
    cy: f32,
    color: Color32,
) {
    painter.circle_filled(p(cx, cy), 3.1 * sw, color);
    let w = Stroke::new(sw * 1.35, Color32::WHITE);
    painter.line_segment([p(cx - 1.7, cy), p(cx + 1.7, cy)], w);
    painter.line_segment([p(cx, cy - 1.7), p(cx, cy + 1.7)], w);
}

#[allow(clippy::too_many_arguments)]
fn draw_arc(
    painter: &Painter,
    p: &impl Fn(f32, f32) -> Pos2,
    cx: f32,
    cy: f32,
    radius: f32,
    start_deg: f32,
    end_deg: f32,
    steps: usize,
    stroke: Stroke,
) {
    let mut prev = {
        let a = start_deg * PI / 180.0;
        p(cx + radius * a.cos(), cy + radius * a.sin())
    };
    for i in 1..=steps {
        let t = (i as f32) / (steps as f32);
        let a = (start_deg + (end_deg - start_deg) * t) * PI / 180.0;
        let curr = p(cx + radius * a.cos(), cy + radius * a.sin());
        painter.line_segment([prev, curr], stroke);
        prev = curr;
    }
}

fn draw_ellipse_meridian(
    painter: &Painter,
    p: &impl Fn(f32, f32) -> Pos2,
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    stroke: Stroke,
) {
    let steps = 16;
    let mut prev = p(cx + rx, cy);
    for i in 1..=steps {
        let a = (i as f32) * 2.0 * PI / (steps as f32);
        let curr = p(cx + rx * a.cos(), cy + ry * a.sin());
        painter.line_segment([prev, curr], stroke);
        prev = curr;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn button_with_the_focus_looks_different() {
        for style in [DialogBtnStyle::Primary, DialogBtnStyle::Danger, DialogBtnStyle::Standard] {
            let ctx = egui::Context::default();
            let paint = |is_focused: bool| {
                let mut shapes = 0;
                for _ in 0..3 {
                    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
                        let button = dialog_button(ui, None, "Skip", style, true);
                        if is_focused {
                            button.request_focus();
                        }
                    });
                    shapes = output.shapes.len();
                }
                shapes
            };
            assert_eq!(paint(false) + 1, paint(true));
        }
    }

    fn make_entry(name: &str, kind: EntryKind) -> RemoteEntry {
        RemoteEntry {
            name: name.to_string(),
            full_path: format!("/{name}"),
            kind,
            size: 128,
            modified: None,
            permissions: None,
            owner: None,
            group: None,
            symlink_target: None,
            time_precision: Default::default(),
        }
    }

    #[test]
    fn all_file_extensions_classified() {
        assert_eq!(icon_for_entry(&make_entry("..", EntryKind::Directory)), IconKind::FolderUp);
        assert_eq!(icon_for_entry(&make_entry("src", EntryKind::Directory)), IconKind::Folder);
        assert_eq!(icon_for_entry(&make_entry("current", EntryKind::Symlink)), IconKind::Symlink);

        for name in ["readme.txt", "CHANGELOG.md", "server.log"] {
            assert_eq!(icon_for_entry(&make_entry(name, EntryKind::File)), IconKind::FileText);
        }
        for name in [
            "Cargo.toml",
            "config.json",
            "docker.yaml",
            "ci.yml",
            "winscp.ini",
            "nginx.conf",
            "app.cfg",
            "pom.xml",
        ] {
            assert_eq!(icon_for_entry(&make_entry(name, EntryKind::File)), IconKind::FileConfig);
        }
        for name in ["deploy.sh", "init.bash", "build.ps1", "run.bat", "setup.cmd"] {
            assert_eq!(icon_for_entry(&make_entry(name, EntryKind::File)), IconKind::FileScript);
        }
        assert_eq!(icon_for_entry(&make_entry("manual.pdf", EntryKind::File)), IconKind::FilePdf);
        for name in ["winscp.exe", "shell.dll", "installer.msi"] {
            assert_eq!(
                icon_for_entry(&make_entry(name, EntryKind::File)),
                IconKind::FileExecutable
            );
        }
        for name in ["main.rs", "app.py", "index.ts", "style.css"] {
            assert_eq!(icon_for_entry(&make_entry(name, EntryKind::File)), IconKind::FileCode);
        }
        for name in ["backup.zip", "release.tar", "logs.gz", "pkg.7z"] {
            assert_eq!(icon_for_entry(&make_entry(name, EntryKind::File)), IconKind::FileArchive);
        }
        for name in ["logo.png", "photo.jpg", "icon.svg", "banner.webp"] {
            assert_eq!(icon_for_entry(&make_entry(name, EntryKind::File)), IconKind::FileImage);
        }
        assert_eq!(
            icon_for_entry(&make_entry("mystery.dat", EntryKind::File)),
            IconKind::FileGeneric
        );
    }
}
