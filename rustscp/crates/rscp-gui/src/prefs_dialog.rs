use crate::i18n::{Lang, UiText};
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::{
    AppPreferences, DoubleClickAction, EditorEncoding, ExternalEditorRule, QueueOnceEmptyAction,
    ViewMode,
};
use crate::theme::UiTheme;
use egui::{Color32, RichText, ScrollArea, TextEdit};
use rscp_core::{FilenameCaseMode, ResumeSupport, SizeFormatMode, TransferOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PrefsPage {
    #[default]
    Environment,
    Panels,
    TransferQueue,
    Editors,
    Logging,
    SecurityStorage,
}

impl PrefsPage {
    pub(crate) const ALL: [Self; 6] = [
        Self::Environment,
        Self::Panels,
        Self::TransferQueue,
        Self::Editors,
        Self::Logging,
        Self::SecurityStorage,
    ];

    fn icon(self) -> IconKind {
        match self {
            Self::Environment => IconKind::Settings,
            Self::Panels => IconKind::Commander,
            Self::TransferQueue => IconKind::TransferSettings,
            Self::Editors => IconKind::Edit,
            Self::Logging => IconKind::FileText,
            Self::SecurityStorage => IconKind::Lock,
        }
    }

    fn label(self, txt: &UiText) -> &'static str {
        match self {
            Self::Environment => txt.prefs_page_env,
            Self::Panels => txt.prefs_page_panels,
            Self::TransferQueue => txt.prefs_page_transfer,
            Self::Editors => txt.prefs_page_editors,
            Self::Logging => txt.prefs_page_logging,
            Self::SecurityStorage => txt.prefs_page_security,
        }
    }

    fn matches_query(self, query_lower: &str, txt: &UiText) -> bool {
        if query_lower.is_empty() {
            return true;
        }
        let haystack: &[&str] = match self {
            Self::Environment => &[
                txt.prefs_page_env,
                txt.pref_interface,
                txt.act_commander_view,
                txt.act_explorer_view,
                txt.pref_theme,
                txt.pref_theme_light,
                txt.pref_theme_dark,
                txt.pref_language,
                "English",
                "Tiếng Việt",
                txt.prefs_show_login_startup,
                txt.pref_use_recycle_bin,
                txt.pref_show_queue,
                txt.pref_section_behavior,
                txt.pref_confirm_copy,
                txt.pref_confirm_delete,
                txt.prefs_confirm_overwrite,
                txt.prefs_confirm_dd,
                txt.prefs_confirm_close_sessions,
            ],
            Self::Panels => &[
                txt.prefs_page_panels,
                txt.pref_show_hidden,
                txt.prefs_size_format,
                txt.prefs_size_short,
                txt.prefs_size_kb,
                txt.prefs_size_bytes,
                txt.prefs_dblclick_action,
                txt.prefs_dblclick_open,
                txt.prefs_dblclick_edit,
                txt.prefs_dblclick_copy,
                txt.prefs_auto_refresh,
                txt.prefs_swap_panels,
                txt.prefs_show_local_tree,
                txt.prefs_show_remote_tree,
                txt.pref_compare_time,
                txt.pref_compare_size,
                txt.col_menu_title,
                txt.col_size,
                txt.col_changed,
                txt.col_rights,
                txt.col_owner,
                txt.col_ext,
            ],
            Self::TransferQueue => &[
                txt.prefs_page_transfer,
                txt.panel_queue,
                txt.prefs_max_concurrent,
                txt.prefs_bg_default,
                txt.prefs_save_queue,
                txt.prefs_notify_done,
                txt.queue_once_empty,
                txt.fg_stay_idle,
                txt.fg_disconnect,
                txt.prefs_reconnect_retries,
                txt.prefs_transfer_reconnect,
                txt.xfer_title,
                txt.xfer_case_label,
                txt.xfer_case_unchanged,
                txt.xfer_case_lower,
                txt.xfer_case_upper,
                txt.xfer_case_first,
                txt.xfer_case_83,
                txt.xfer_excl_hidden,
                txt.xfer_excl_empty,
                txt.xfer_remove_bom,
                txt.xfer_resume,
                txt.xfer_resume_on,
                txt.xfer_resume_smart,
                txt.xfer_resume_off,
                txt.xfer_resume_kb,
            ],
            Self::Editors => &[
                txt.prefs_page_editors,
                txt.prefs_ext_editors,
                txt.prefs_ext_mask,
                txt.prefs_ext_cmd,
                txt.prefs_ext_add,
                txt.editor_title,
                txt.prefs_ed_wrap,
                txt.prefs_ed_line_nums,
                txt.prefs_ed_font_size,
                txt.prefs_ed_encoding,
                txt.ed_enc_utf8,
                txt.ed_enc_utf8_bom,
                txt.ed_enc_ansi,
            ],
            Self::Logging => &[
                txt.prefs_page_logging,
                txt.prefs_enable_file_log,
                txt.prefs_log_path,
                txt.prefs_log_append,
                txt.prefs_log_overwrite,
                txt.prefs_enable_xml_log,
                txt.prefs_xml_log_path,
            ],
            Self::SecurityStorage => &[
                txt.prefs_page_security,
                txt.prefs_mp_section,
                txt.prefs_mp_current,
                txt.prefs_mp_new,
                txt.prefs_mp_confirm,
                txt.prefs_mp_set_btn,
                txt.prefs_mp_remove_btn,
                txt.prefs_mp_active,
                txt.prefs_mp_not_set,
                txt.prefs_custom_terminal,
                txt.prefs_open_cleanup,
                txt.cleanup_title,
            ],
        };
        haystack
            .iter()
            .any(|text| text.to_lowercase().contains(query_lower))
    }
}

#[derive(Default)]
pub struct PreferencesDialogState {
    pub open: bool,
    pub page: PrefsPage,
    pub search: String,
    pub new_ed_mask: String,
    pub new_ed_cmd: String,
    pub mp_current: String,
    pub mp_new: String,
    pub mp_confirm: String,
    pub mp_status: Option<(bool, String)>,
}

impl PreferencesDialogState {
    pub fn clear_passwords(&mut self) {
        self.mp_current.clear();
        self.mp_new.clear();
        self.mp_confirm.clear();
    }

    /// Whether something is typed on the page that has a button of its own.
    fn is_unfinished(&self) -> bool {
        let texts: &[&String] = match self.page {
            PrefsPage::SecurityStorage => &[&self.mp_current, &self.mp_new, &self.mp_confirm],
            PrefsPage::Editors => &[&self.new_ed_mask, &self.new_ed_cmd],
            _ => &[],
        };
        texts.iter().any(|text| !text.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreferencesAction {
    None,
    Applied,
    OpenCleanup,
    MasterPasswordChange {
        current: String,
        new_password: String,
    },
    MasterPasswordRemove {
        current: String,
    },
}

fn centered_window_pos(ctx: &egui::Context, width: f32, height: f32) -> egui::Pos2 {
    let rect = ctx.content_rect();
    egui::pos2(
        (rect.center().x - width * 0.5).max(16.0),
        (rect.center().y - height * 0.5).max(36.0),
    )
}

fn white_box<R>(
    ui: &mut egui::Ui,
    width: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let border = if ui.visuals().dark_mode {
        Color32::from_rgb(69, 69, 69)
    } else {
        Color32::from_rgb(189, 189, 189)
    };
    egui::Frame::group(ui.style())
        .fill(ui.visuals().extreme_bg_color)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(2))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            let inner = (width - 18.0).max(120.0);
            ui.set_min_width(inner);
            ui.set_max_width(inner);
            add_contents(ui)
        })
}

fn page_header(ui: &mut egui::Ui, icon: IconKind, title: &str) {
    ui.horizontal(|ui| {
        icons::draw_icon(ui, icon, 18.0);
        ui.add_space(4.0);
        ui.label(RichText::new(title).size(14.0).strong());
    });
    ui.add_space(3.0);
    ui.separator();
    ui.add_space(6.0);
}

fn section_heading(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title).strong());
    ui.add_space(3.0);
}

fn wrapped_grid_label(ui: &mut egui::Ui, width: f32, text: &str) {
    ui.vertical(|ui| {
        ui.set_width(width);
        ui.add(egui::Label::new(text).wrap());
    });
}

fn sidebar_row(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    selected: bool,
    highlighted: bool,
    dimmed: bool,
    width: f32,
) -> egui::Response {
    let row_height = 26.0;
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(width, row_height), egui::Sense::click());

    if ui.is_rect_visible(rect) {
        let dark = ui.visuals().dark_mode;
        let clip = rect.intersect(ui.clip_rect());
        let painter = ui.painter_at(clip);

        if selected {
            let fill = if dark {
                Color32::from_rgb(9, 71, 113)
            } else {
                Color32::from_rgb(204, 232, 255)
            };
            painter.rect(
                rect,
                egui::CornerRadius::same(2),
                fill,
                egui::Stroke::new(1.0, Color32::from_rgb(0, 120, 215)),
                egui::StrokeKind::Inside,
            );
        } else if response.hovered() {
            painter.rect_filled(
                rect,
                egui::CornerRadius::same(2),
                ui.visuals().widgets.hovered.bg_fill,
            );
        } else if highlighted {
            let tint = if dark {
                Color32::from_rgb(46, 56, 40)
            } else {
                Color32::from_rgb(255, 249, 219)
            };
            painter.rect_filled(rect, egui::CornerRadius::same(2), tint);
        }

        let icon_size = 14.0;
        let icon_rect = egui::Rect::from_min_size(
            egui::pos2(
                (rect.min.x + 6.0).round(),
                (rect.center().y - icon_size * 0.5).round(),
            ),
            egui::vec2(icon_size, icon_size),
        );
        icons::paint_icon(&painter, icon_rect, icon);

        let text_color = if selected && dark {
            Color32::WHITE
        } else if dimmed {
            ui.visuals().weak_text_color()
        } else {
            ui.visuals().text_color()
        };
        let font_id = egui::TextStyle::Body.resolve(ui.style());
        let text_clip = egui::Rect::from_min_max(
            egui::pos2(rect.min.x + 25.0, rect.min.y),
            egui::pos2(rect.max.x - 6.0, rect.max.y),
        )
        .intersect(clip);
        let text_painter = ui.painter_at(text_clip);
        let galley = text_painter.layout_no_wrap(label.to_owned(), font_id, text_color);
        let text_pos = egui::pos2(
            (rect.min.x + 25.0).round(),
            (rect.center().y - galley.size().y * 0.5).round(),
        );
        text_painter.galley(text_pos, galley, text_color);
    }

    response
}

fn status_banner(ui: &mut egui::Ui, ok: bool, message: &str) {
    let dark = ui.visuals().dark_mode;
    let (fill, border, fg, icon) = if ok {
        (
            if dark {
                Color32::from_rgb(24, 52, 32)
            } else {
                Color32::from_rgb(232, 247, 236)
            },
            Color32::from_rgb(46, 158, 68),
            if dark {
                Color32::from_rgb(138, 224, 156)
            } else {
                Color32::from_rgb(24, 110, 44)
            },
            IconKind::Check,
        )
    } else {
        (
            if dark {
                Color32::from_rgb(66, 26, 26)
            } else {
                Color32::from_rgb(253, 235, 235)
            },
            Color32::from_rgb(202, 46, 42),
            if dark {
                Color32::from_rgb(248, 152, 146)
            } else {
                Color32::from_rgb(165, 24, 20)
            },
            IconKind::Warning,
        )
    };

    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(2))
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                icons::draw_icon(ui, icon, 14.0);
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(message).small().color(fg)).wrap());
            });
        });
}

pub fn show_preferences_dialog(
    ctx: &egui::Context,
    state: &mut PreferencesDialogState,
    prefs: &mut AppPreferences,
    transfer_opts: &mut TransferOptions,
    has_master_password: bool,
    txt: &UiText,
) -> PreferencesAction {
    if !state.open {
        return PreferencesAction::None;
    }

    let mut action = PreferencesAction::None;
    let mut open = state.open;
    let mut close_requested = false;
    let keys = crate::dialog_keys::dialog_keys(ctx, "winscp_preferences_dialog_v3");
    let mut is_searching = false;

    egui::Window::new(txt.pref_title)
        .id(egui::Id::new("winscp_preferences_dialog_v3"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 700.0, 500.0))
        .default_size([700.0, 500.0])
        .min_size([640.0, 440.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            let body = crate::dialogs::BodyHeight::new(ui, "preferences_body", 48.0, 280.0);
            let body_h = body.height;
            let sidebar_w = 185.0;

            // Evaluate search matches once per frame
            let query_lower = state.search.trim().to_lowercase();
            let matching_pages: Vec<PrefsPage> = PrefsPage::ALL
                .iter()
                .copied()
                .filter(|p| p.matches_query(&query_lower, txt))
                .collect();
            if !query_lower.is_empty()
                && !matching_pages.is_empty()
                && !matching_pages.contains(&state.page)
            {
                state.page = matching_pages[0];
            }

            ui.horizontal_top(|ui| {
                // LEFT SIDEBAR: search input + 6 category rows
                ui.vertical(|ui| {
                    ui.set_width(sidebar_w);
                    ui.set_min_height(body_h);

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 3.0;
                        let clear_reserve = if state.search.is_empty() { 0.0 } else { 22.0 };
                        let search_w = (sidebar_w - clear_reserve).max(110.0);
                        let search = ui.add(
                            TextEdit::singleline(&mut state.search)
                                .hint_text(txt.prefs_search_hint)
                                .desired_width(search_w),
                        );
                        is_searching = search.has_focus() || search.lost_focus();
                        if !state.search.is_empty()
                            && icons::clear_inline_button(ui, txt.act_clear_filter).clicked()
                        {
                            state.search.clear();
                        }
                    });

                    ui.add_space(6.0);

                    let border = if ui.visuals().dark_mode {
                        Color32::from_rgb(69, 69, 69)
                    } else {
                        Color32::from_rgb(189, 189, 189)
                    };
                    let list_h = (body_h - 32.0).max(220.0);
                    egui::Frame::group(ui.style())
                        .fill(ui.visuals().extreme_bg_color)
                        .stroke(egui::Stroke::new(1.0, border))
                        .corner_radius(egui::CornerRadius::same(2))
                        .inner_margin(egui::Margin::same(5))
                        .show(ui, |ui| {
                            let row_w = (sidebar_w - 12.0).max(150.0);
                            ui.set_min_width(row_w);
                            ui.set_min_height((list_h - 12.0).max(200.0));
                            ui.spacing_mut().item_spacing.y = 2.0;

                            let filter_active = !query_lower.is_empty();
                            let has_any_match = !matching_pages.is_empty();

                            for page in PrefsPage::ALL {
                                let is_match = matching_pages.contains(&page);
                                if filter_active && has_any_match && !is_match {
                                    continue;
                                }
                                let selected = state.page == page;
                                let highlighted = filter_active && is_match && !selected;
                                let dimmed = filter_active && !has_any_match;
                                if sidebar_row(
                                    ui,
                                    page.icon(),
                                    page.label(txt),
                                    selected,
                                    highlighted,
                                    dimmed,
                                    row_w,
                                )
                                .clicked()
                                {
                                    state.page = page;
                                }
                            }
                        });
                });

                ui.add_space(8.0);

                // RIGHT CONTENT PANEL: scrollable per active page
                ui.vertical(|ui| {
                    let right_w = ui.available_width().max(380.0);
                    ui.set_min_width(right_w);
                    ui.set_min_height(body_h);

                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            let inner_w = (right_w - 18.0).max(350.0);
                            ui.set_min_width(inner_w);
                            ui.set_min_height((body_h - 18.0).max(240.0));

                            ScrollArea::vertical()
                                .id_salt(("prefs_page_scroll", state.page))
                                .max_height((body_h - 18.0).max(240.0))
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    let content_w = (ui.available_width() - 6.0).max(320.0);
                                    ui.set_max_width(content_w);

                                    match state.page {
                                        PrefsPage::Environment => {
                                            render_page_environment(ui, prefs, content_w, txt);
                                        }
                                        PrefsPage::Panels => {
                                            render_page_panels(ui, prefs, content_w, txt);
                                        }
                                        PrefsPage::TransferQueue => {
                                            render_page_transfer_queue(
                                                ui,
                                                prefs,
                                                transfer_opts,
                                                content_w,
                                                txt,
                                            );
                                        }
                                        PrefsPage::Editors => {
                                            render_page_editors(ui, state, prefs, content_w, txt);
                                        }
                                        PrefsPage::Logging => {
                                            render_page_logging(ui, prefs, content_w, txt);
                                        }
                                        PrefsPage::SecurityStorage => {
                                            let sec_act = render_page_security_storage(
                                                ui,
                                                state,
                                                prefs,
                                                has_master_password,
                                                content_w,
                                                txt,
                                            );
                                            if !matches!(sec_act, PreferencesAction::None) {
                                                action = sec_act;
                                            }
                                        }
                                    }
                                });
                        });
                });
            });

            // BOTTOM FOOTER BAR
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if icons::dialog_button(
                        ui,
                        None,
                        txt.btn_cancel,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        close_requested = true;
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Check),
                        txt.btn_ok,
                        DialogBtnStyle::Primary,
                        true,
                    )
                    .clicked()
                    {
                        if matches!(action, PreferencesAction::None) {
                            action = PreferencesAction::Applied;
                        }
                        close_requested = true;
                    }
                });
            });
            body.finish(ui);
        });

    if keys.confirms(ctx)
        && !is_searching
        && !state.is_unfinished()
        && !close_requested
        && matches!(action, PreferencesAction::None)
    {
        action = PreferencesAction::Applied;
        close_requested = true;
    }
    if keys.escape && !state.search.is_empty() {
        // As in the original, the search is left first.
        state.search.clear();
    } else {
        close_requested |= keys.escape;
    }
    state.open = open && !close_requested;
    if !state.open {
        state.clear_passwords();
        state.new_ed_mask.clear();
        state.new_ed_cmd.clear();
    }
    action
}

fn render_page_environment(
    ui: &mut egui::Ui,
    prefs: &mut AppPreferences,
    width: f32,
    txt: &UiText,
) {
    page_header(ui, IconKind::Settings, txt.prefs_page_env);

    white_box(ui, width, |ui| {
        let label_col_w = (width * 0.30).clamp(105.0, 145.0);
        let value_col_w = (width - label_col_w - 38.0).max(180.0);
        egui::Grid::new("prefs_env_appearance_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.set_width(label_col_w);
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, IconKind::Commander, 14.0);
                        ui.add(egui::Label::new(RichText::new(txt.pref_interface).strong()).wrap());
                    });
                });
                ui.vertical(|ui| {
                    ui.set_max_width(value_col_w);
                    ui.horizontal_wrapped(|ui| {
                        icons::draw_icon(ui, IconKind::Commander, 13.0);
                        ui.radio_value(
                            &mut prefs.view_mode,
                            ViewMode::Commander,
                            txt.act_commander_view,
                        );
                        ui.add_space(6.0);
                        icons::draw_icon(ui, IconKind::Explorer, 13.0);
                        ui.radio_value(
                            &mut prefs.view_mode,
                            ViewMode::Explorer,
                            txt.act_explorer_view,
                        );
                    });
                });
                ui.end_row();

                ui.vertical(|ui| {
                    ui.set_width(label_col_w);
                    ui.horizontal(|ui| {
                        icons::draw_icon(
                            ui,
                            if prefs.theme == UiTheme::WinScpLight {
                                IconKind::ThemeLight
                            } else {
                                IconKind::ThemeDark
                            },
                            14.0,
                        );
                        ui.add(egui::Label::new(RichText::new(txt.pref_theme).strong()).wrap());
                    });
                });
                ui.vertical(|ui| {
                    ui.set_max_width(value_col_w);
                    ui.horizontal_wrapped(|ui| {
                        icons::draw_icon(ui, IconKind::ThemeLight, 13.0);
                        ui.radio_value(
                            &mut prefs.theme,
                            UiTheme::WinScpLight,
                            txt.pref_theme_light,
                        );
                        ui.add_space(6.0);
                        icons::draw_icon(ui, IconKind::ThemeDark, 13.0);
                        ui.radio_value(
                            &mut prefs.theme,
                            UiTheme::WindowsDark,
                            txt.pref_theme_dark,
                        );
                    });
                });
                ui.end_row();

                ui.vertical(|ui| {
                    ui.set_width(label_col_w);
                    ui.horizontal(|ui| {
                        icons::draw_icon(ui, IconKind::Language, 14.0);
                        ui.add(egui::Label::new(RichText::new(txt.pref_language).strong()).wrap());
                    });
                });
                ui.vertical(|ui| {
                    ui.set_max_width(value_col_w);
                    ui.horizontal_wrapped(|ui| {
                        ui.radio_value(&mut prefs.lang, Lang::En, "English");
                        ui.add_space(6.0);
                        ui.radio_value(&mut prefs.lang, Lang::Vi, "Tiếng Việt");
                    });
                });
                ui.end_row();
            });
    });

    ui.add_space(8.0);
    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.checkbox(&mut prefs.show_login_on_startup, txt.prefs_show_login_startup);
        ui.checkbox(&mut prefs.use_recycle_bin, txt.pref_use_recycle_bin);
        ui.checkbox(&mut prefs.show_queue_panel, txt.pref_show_queue);
    });

    ui.add_space(8.0);
    section_heading(ui, txt.pref_section_behavior);
    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.checkbox(&mut prefs.confirm_copy, txt.pref_confirm_copy);
        ui.checkbox(&mut prefs.confirm_delete, txt.pref_confirm_delete);
        ui.checkbox(&mut prefs.confirm_overwrite, txt.prefs_confirm_overwrite);
        ui.checkbox(&mut prefs.confirm_drag_drop, txt.prefs_confirm_dd);
        ui.checkbox(
            &mut prefs.confirm_close_open_sessions,
            txt.prefs_confirm_close_sessions,
        );
    });
}

fn render_page_panels(
    ui: &mut egui::Ui,
    prefs: &mut AppPreferences,
    width: f32,
    txt: &UiText,
) {
    page_header(ui, IconKind::Commander, txt.prefs_page_panels);

    white_box(ui, width, |ui| {
        let combo_w = (width * 0.44).clamp(150.0, 210.0);
        let label_w = (width - combo_w - 38.0).max(140.0);

        egui::Grid::new("prefs_panels_grid")
            .num_columns(2)
            .spacing([10.0, 7.0])
            .show(ui, |ui| {
                wrapped_grid_label(ui, label_w, txt.prefs_size_format);
                let size_text = match &prefs.size_format {
                    SizeFormatMode::Short => txt.prefs_size_short,
                    SizeFormatMode::Kilobytes => txt.prefs_size_kb,
                    SizeFormatMode::Bytes => txt.prefs_size_bytes,
                };
                egui::ComboBox::from_id_salt("prefs_size_format_combo")
                    .width(combo_w)
                    .selected_text(size_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut prefs.size_format,
                            SizeFormatMode::Short,
                            txt.prefs_size_short,
                        );
                        ui.selectable_value(
                            &mut prefs.size_format,
                            SizeFormatMode::Kilobytes,
                            txt.prefs_size_kb,
                        );
                        ui.selectable_value(
                            &mut prefs.size_format,
                            SizeFormatMode::Bytes,
                            txt.prefs_size_bytes,
                        );
                    });
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_dblclick_action);
                let dbl_text = match prefs.double_click_action {
                    DoubleClickAction::Open => txt.prefs_dblclick_open,
                    DoubleClickAction::Edit => txt.prefs_dblclick_edit,
                    DoubleClickAction::Copy => txt.prefs_dblclick_copy,
                };
                egui::ComboBox::from_id_salt("prefs_dblclick_combo")
                    .width(combo_w)
                    .selected_text(dbl_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut prefs.double_click_action,
                            DoubleClickAction::Open,
                            txt.prefs_dblclick_open,
                        );
                        ui.selectable_value(
                            &mut prefs.double_click_action,
                            DoubleClickAction::Edit,
                            txt.prefs_dblclick_edit,
                        );
                        ui.selectable_value(
                            &mut prefs.double_click_action,
                            DoubleClickAction::Copy,
                            txt.prefs_dblclick_copy,
                        );
                    });
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_auto_refresh);
                ui.add(
                    egui::DragValue::new(&mut prefs.auto_refresh_secs)
                        .range(0u64..=3600u64)
                        .speed(1.0),
                );
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(5.0);
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.checkbox(&mut prefs.show_hidden_files, txt.pref_show_hidden);
        ui.checkbox(&mut prefs.natural_sort, txt.prefs_natural_sort);
        ui.checkbox(&mut prefs.show_command_line, txt.act_command_line);
        ui.checkbox(&mut prefs.swap_panels, txt.prefs_swap_panels);
        ui.checkbox(&mut prefs.show_local_tree, txt.prefs_show_local_tree);
        ui.checkbox(
            &mut prefs.show_remote_tree_commander,
            txt.prefs_show_remote_tree,
        );
        ui.checkbox(&mut prefs.compare_by_time, txt.pref_compare_time);
        ui.checkbox(&mut prefs.compare_by_size, txt.pref_compare_size);
    });

    ui.add_space(8.0);
    section_heading(ui, txt.col_menu_title);
    white_box(ui, width, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(14.0, 6.0);
            ui.checkbox(&mut prefs.col_show_size, txt.col_size);
            ui.checkbox(&mut prefs.col_show_changed, txt.col_changed);
            ui.checkbox(&mut prefs.col_show_rights, txt.col_rights);
            ui.checkbox(&mut prefs.col_show_owner, txt.col_owner);
            ui.checkbox(&mut prefs.col_show_group, txt.col_group);
            ui.checkbox(&mut prefs.col_show_ext, txt.col_ext);
        });
    });
}

fn render_page_transfer_queue(
    ui: &mut egui::Ui,
    prefs: &mut AppPreferences,
    transfer_opts: &mut TransferOptions,
    width: f32,
    txt: &UiText,
) {
    page_header(ui, IconKind::TransferSettings, txt.prefs_page_transfer);

    let combo_w = (width * 0.44).clamp(150.0, 210.0);
    let label_w = (width - combo_w - 38.0).max(140.0);

    section_heading(ui, txt.panel_queue);
    white_box(ui, width, |ui| {
        egui::Grid::new("prefs_queue_grid")
            .num_columns(2)
            .spacing([10.0, 7.0])
            .show(ui, |ui| {
                wrapped_grid_label(ui, label_w, txt.prefs_max_concurrent);
                ui.add(
                    egui::DragValue::new(&mut prefs.max_concurrent_transfers)
                        .range(1usize..=9usize)
                        .speed(0.2),
                );
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.queue_once_empty);
                let empty_text = match prefs.queue_once_empty {
                    QueueOnceEmptyAction::StayIdle => txt.fg_stay_idle,
                    QueueOnceEmptyAction::Disconnect => txt.fg_disconnect,
                };
                egui::ComboBox::from_id_salt("prefs_queue_empty_combo")
                    .width(combo_w)
                    .selected_text(empty_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut prefs.queue_once_empty,
                            QueueOnceEmptyAction::StayIdle,
                            txt.fg_stay_idle,
                        );
                        ui.selectable_value(
                            &mut prefs.queue_once_empty,
                            QueueOnceEmptyAction::Disconnect,
                            txt.fg_disconnect,
                        );
                    });
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_reconnect_retries);
                ui.add(
                    egui::DragValue::new(&mut prefs.reconnect_max_retries)
                        .range(0usize..=10usize)
                        .speed(0.2),
                );
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_transfer_reconnect);
                ui.add(
                    egui::DragValue::new(&mut prefs.transfer_reconnect_secs)
                        .range(0u64..=86_400u64)
                        .speed(1.0),
                );
                ui.end_row();
            });

        ui.add_space(5.0);
        ui.checkbox(
            &mut prefs.transfer_in_background_default,
            txt.prefs_bg_default,
        );
        ui.checkbox(&mut prefs.save_queue, txt.prefs_save_queue);
        ui.checkbox(&mut prefs.notify_when_done, txt.prefs_notify_done);
    });

    ui.add_space(8.0);
    section_heading(ui, txt.xfer_title);
    white_box(ui, width, |ui| {
        egui::Grid::new("prefs_xfer_defaults_grid")
            .num_columns(2)
            .spacing([10.0, 7.0])
            .show(ui, |ui| {
                wrapped_grid_label(ui, label_w, txt.xfer_case_label);
                let case_text = match &transfer_opts.filename_case {
                    FilenameCaseMode::Unchanged => txt.xfer_case_unchanged,
                    FilenameCaseMode::Lower => txt.xfer_case_lower,
                    FilenameCaseMode::Upper => txt.xfer_case_upper,
                    FilenameCaseMode::FirstUpper => txt.xfer_case_first,
                    FilenameCaseMode::Lower83 => txt.xfer_case_83,
                };
                egui::ComboBox::from_id_salt("prefs_filename_case_combo")
                    .width(combo_w)
                    .selected_text(case_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut transfer_opts.filename_case,
                            FilenameCaseMode::Unchanged,
                            txt.xfer_case_unchanged,
                        );
                        ui.selectable_value(
                            &mut transfer_opts.filename_case,
                            FilenameCaseMode::Lower,
                            txt.xfer_case_lower,
                        );
                        ui.selectable_value(
                            &mut transfer_opts.filename_case,
                            FilenameCaseMode::Upper,
                            txt.xfer_case_upper,
                        );
                        ui.selectable_value(
                            &mut transfer_opts.filename_case,
                            FilenameCaseMode::FirstUpper,
                            txt.xfer_case_first,
                        );
                        ui.selectable_value(
                            &mut transfer_opts.filename_case,
                            FilenameCaseMode::Lower83,
                            txt.xfer_case_83,
                        );
                    });
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.xfer_resume);
                ui.vertical(|ui| {
                    ui.set_max_width(combo_w);
                    ui.horizontal_wrapped(|ui| {
                        let is_on = matches!(transfer_opts.resume, ResumeSupport::On);
                        let is_smart = matches!(transfer_opts.resume, ResumeSupport::Smart(_));
                        let is_off = matches!(transfer_opts.resume, ResumeSupport::Off);
                        if ui.radio(is_on, txt.xfer_resume_on).clicked() {
                            transfer_opts.resume = ResumeSupport::On;
                        }
                        if ui.radio(is_smart, txt.xfer_resume_smart).clicked() && !is_smart {
                            transfer_opts.resume = ResumeSupport::Smart(100 * 1024);
                        }
                        if ui.radio(is_off, txt.xfer_resume_off).clicked() {
                            transfer_opts.resume = ResumeSupport::Off;
                        }
                    });
                });
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.xfer_resume_kb);
                match &mut transfer_opts.resume {
                    ResumeSupport::Smart(threshold_bytes) => {
                        let mut kb = *threshold_bytes / 1024;
                        if ui
                            .add(
                                egui::DragValue::new(&mut kb)
                                    .range(1u64..=1_048_576u64)
                                    .speed(10.0),
                            )
                            .changed()
                        {
                            *threshold_bytes = kb.saturating_mul(1024);
                        }
                    }
                    _ => {
                        let mut dummy_kb: u64 = 100;
                        ui.add_enabled(
                            false,
                            egui::DragValue::new(&mut dummy_kb).range(1u64..=1_048_576u64),
                        );
                    }
                }
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(5.0);
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.checkbox(&mut transfer_opts.exclude_hidden, txt.xfer_excl_hidden);
        ui.checkbox(&mut transfer_opts.exclude_empty_dirs, txt.xfer_excl_empty);
        ui.checkbox(&mut transfer_opts.remove_bom, txt.xfer_remove_bom);
    });
}

fn render_page_editors(
    ui: &mut egui::Ui,
    state: &mut PreferencesDialogState,
    prefs: &mut AppPreferences,
    width: f32,
    txt: &UiText,
) {
    page_header(ui, IconKind::Edit, txt.prefs_page_editors);

    section_heading(ui, txt.prefs_ext_editors);
    white_box(ui, width, |ui| {
        let len = prefs.external_editors.len();
        let mut move_up_idx: Option<usize> = None;
        let mut move_down_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;

        if len > 0 {
            let stripe = ui.visuals().faint_bg_color;
            for (idx, rule) in prefs.external_editors.iter_mut().enumerate() {
                let row_bg = if idx % 2 == 1 {
                    stripe
                } else {
                    Color32::TRANSPARENT
                };
                egui::Frame::new()
                    .fill(row_bg)
                    .corner_radius(egui::CornerRadius::same(2))
                    .inner_margin(egui::Margin::symmetric(4, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut rule.enabled, "");
                            let text_avail = (ui.available_width() - 84.0).max(120.0);
                            ui.vertical(|ui| {
                                ui.set_width(text_avail);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&rule.mask).monospace().strong(),
                                    )
                                    .wrap(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&rule.command)
                                            .monospace()
                                            .small()
                                            .color(ui.visuals().weak_text_color()),
                                    )
                                    .wrap(),
                                );
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    if icons::icon_button(
                                        ui,
                                        IconKind::Delete,
                                        "",
                                        txt.btn_delete,
                                    )
                                    .clicked()
                                    {
                                        remove_idx = Some(idx);
                                    }
                                    ui.add_enabled_ui(idx + 1 < len, |ui| {
                                        if icons::icon_button(
                                            ui,
                                            IconKind::ArrowDown,
                                            "",
                                            txt.act_move_down,
                                        )
                                        .clicked()
                                        {
                                            move_down_idx = Some(idx);
                                        }
                                    });
                                    ui.add_enabled_ui(idx > 0, |ui| {
                                        if icons::icon_button(
                                            ui,
                                            IconKind::ArrowUp,
                                            "",
                                            txt.act_move_up,
                                        )
                                        .clicked()
                                        {
                                            move_up_idx = Some(idx);
                                        }
                                    });
                                },
                            );
                        });
                    });
            }
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
        }

        if let Some(i) = move_up_idx {
            if i > 0 && i < prefs.external_editors.len() {
                prefs.external_editors.swap(i, i - 1);
            }
        } else if let Some(i) = move_down_idx {
            if i + 1 < prefs.external_editors.len() {
                prefs.external_editors.swap(i, i + 1);
            }
        } else if let Some(i) = remove_idx {
            if i < prefs.external_editors.len() {
                prefs.external_editors.remove(i);
            }
        }

        let label_w = (width * 0.25).clamp(80.0, 115.0);
        let field_total = (width - label_w - 36.0).max(180.0);

        egui::Grid::new("prefs_ext_ed_add_grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                wrapped_grid_label(ui, label_w, txt.prefs_ext_mask);
                ui.add(
                    TextEdit::singleline(&mut state.new_ed_mask)
                        .hint_text("*.rs; *.toml; *.txt")
                        .desired_width(field_total),
                );
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_ext_cmd);
                ui.horizontal(|ui| {
                    let edit_w = (field_total - 102.0).max(110.0);
                    ui.add(
                        TextEdit::singleline(&mut state.new_ed_cmd)
                            .code_editor()
                            .desired_width(edit_w),
                    );
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::FolderOpen),
                        txt.btn_browse,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            state.new_ed_cmd = path.to_string_lossy().into_owned();
                        }
                    }
                });
                ui.end_row();
            });

        ui.add_space(5.0);
        let can_add =
            !state.new_ed_mask.trim().is_empty() && !state.new_ed_cmd.trim().is_empty();
        ui.horizontal(|ui| {
            if icons::dialog_button(
                ui,
                Some(IconKind::NewFile),
                txt.prefs_ext_add,
                DialogBtnStyle::Standard,
                can_add,
            )
            .clicked()
            {
                prefs.external_editors.push(ExternalEditorRule {
                    mask: state.new_ed_mask.trim().to_string(),
                    command: state.new_ed_cmd.trim().to_string(),
                    enabled: true,
                });
                state.new_ed_mask.clear();
                state.new_ed_cmd.clear();
            }
        });
    });

    ui.add_space(8.0);
    section_heading(ui, txt.editor_title);
    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        ui.checkbox(&mut prefs.editor_word_wrap, txt.prefs_ed_wrap);
        ui.checkbox(&mut prefs.editor_line_numbers, txt.prefs_ed_line_nums);

        ui.add_space(4.0);
        let combo_w = (width * 0.44).clamp(150.0, 210.0);
        let label_w = (width - combo_w - 38.0).max(140.0);

        egui::Grid::new("prefs_internal_ed_grid")
            .num_columns(2)
            .spacing([10.0, 7.0])
            .show(ui, |ui| {
                wrapped_grid_label(ui, label_w, txt.prefs_ed_font_size);
                ui.add(
                    egui::DragValue::new(&mut prefs.editor_font_size)
                        .range(9.0f32..=24.0f32)
                        .speed(0.5)
                        .max_decimals(1),
                );
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_ed_encoding);
                let enc_text = match prefs.editor_default_encoding {
                    EditorEncoding::Utf8 => txt.ed_enc_utf8,
                    EditorEncoding::Utf8Bom => txt.ed_enc_utf8_bom,
                    EditorEncoding::Windows1252 => txt.ed_enc_ansi,
                };
                egui::ComboBox::from_id_salt("prefs_ed_encoding_combo")
                    .width(combo_w)
                    .selected_text(enc_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut prefs.editor_default_encoding,
                            EditorEncoding::Utf8,
                            txt.ed_enc_utf8,
                        );
                        ui.selectable_value(
                            &mut prefs.editor_default_encoding,
                            EditorEncoding::Utf8Bom,
                            txt.ed_enc_utf8_bom,
                        );
                        ui.selectable_value(
                            &mut prefs.editor_default_encoding,
                            EditorEncoding::Windows1252,
                            txt.ed_enc_ansi,
                        );
                    });
                ui.end_row();
            });
    });
}

fn render_page_logging(
    ui: &mut egui::Ui,
    prefs: &mut AppPreferences,
    width: f32,
    txt: &UiText,
) {
    page_header(ui, IconKind::FileText, txt.prefs_page_logging);

    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.checkbox(&mut prefs.enable_file_log, txt.prefs_enable_file_log);

        ui.add_enabled_ui(prefs.enable_file_log, |ui| {
            ui.add(egui::Label::new(txt.prefs_log_path).wrap());
            ui.horizontal(|ui| {
                let edit_w = (ui.available_width() - 104.0).max(150.0);
                ui.add(
                    TextEdit::singleline(&mut prefs.log_file_path)
                        .hint_text("rustscp-!Y-!M-!D.log")
                        .desired_width(edit_w),
                );
                if icons::dialog_button(
                    ui,
                    Some(IconKind::FolderOpen),
                    txt.btn_browse,
                    DialogBtnStyle::Standard,
                    prefs.enable_file_log,
                )
                .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Log", &["log", "txt"])
                        .set_file_name("rustscp-!Y-!M-!D.log")
                        .save_file()
                    {
                        prefs.log_file_path = path.to_string_lossy().into_owned();
                    }
                }
            });

            ui.horizontal_wrapped(|ui| {
                ui.radio_value(&mut prefs.log_file_append, true, txt.prefs_log_append);
                ui.add_space(10.0);
                ui.radio_value(&mut prefs.log_file_append, false, txt.prefs_log_overwrite);
            });
        });
    });

    ui.add_space(8.0);
    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.checkbox(&mut prefs.enable_xml_log, txt.prefs_enable_xml_log);

        ui.add_enabled_ui(prefs.enable_xml_log, |ui| {
            ui.add(egui::Label::new(txt.prefs_xml_log_path).wrap());
            ui.horizontal(|ui| {
                let edit_w = (ui.available_width() - 104.0).max(150.0);
                ui.add(
                    TextEdit::singleline(&mut prefs.xml_log_path)
                        .hint_text("rustscp-!Y-!M-!D.xml")
                        .desired_width(edit_w),
                );
                if icons::dialog_button(
                    ui,
                    Some(IconKind::FolderOpen),
                    txt.btn_browse,
                    DialogBtnStyle::Standard,
                    prefs.enable_xml_log,
                )
                .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("XML", &["xml"])
                        .set_file_name("rustscp-!Y-!M-!D.xml")
                        .save_file()
                    {
                        prefs.xml_log_path = path.to_string_lossy().into_owned();
                    }
                }
            });
        });
    });
}

fn render_page_security_storage(
    ui: &mut egui::Ui,
    state: &mut PreferencesDialogState,
    prefs: &mut AppPreferences,
    has_master_password: bool,
    width: f32,
    txt: &UiText,
) -> PreferencesAction {
    let mut action = PreferencesAction::None;

    page_header(ui, IconKind::Lock, txt.prefs_page_security);

    section_heading(ui, txt.prefs_mp_section);
    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;

        // Master Password status badge
        let dark = ui.visuals().dark_mode;
        let (badge_fill, badge_border, badge_fg, badge_icon, badge_text) = if has_master_password {
            (
                if dark {
                    Color32::from_rgb(24, 52, 32)
                } else {
                    Color32::from_rgb(232, 247, 236)
                },
                Color32::from_rgb(46, 158, 68),
                if dark {
                    Color32::from_rgb(138, 224, 156)
                } else {
                    Color32::from_rgb(24, 110, 44)
                },
                IconKind::Lock,
                txt.prefs_mp_active,
            )
        } else {
            (
                if dark {
                    Color32::from_rgb(46, 48, 54)
                } else {
                    Color32::from_rgb(242, 244, 248)
                },
                if dark {
                    Color32::from_rgb(84, 88, 96)
                } else {
                    Color32::from_rgb(184, 192, 202)
                },
                ui.visuals().weak_text_color(),
                IconKind::Info,
                txt.prefs_mp_not_set,
            )
        };
        egui::Frame::new()
            .fill(badge_fill)
            .stroke(egui::Stroke::new(1.0, badge_border))
            .corner_radius(egui::CornerRadius::same(2))
            .inner_margin(egui::Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    icons::draw_icon(ui, badge_icon, 14.0);
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(RichText::new(badge_text).small().strong().color(badge_fg))
                            .wrap(),
                    );
                });
            });

        let label_w = (width * 0.36).clamp(120.0, 165.0);
        let input_w = (width - label_w - 38.0).max(140.0);

        egui::Grid::new("prefs_mp_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                if has_master_password {
                    wrapped_grid_label(ui, label_w, txt.prefs_mp_current);
                    ui.add(
                        TextEdit::singleline(&mut state.mp_current)
                            .password(true)
                            .desired_width(input_w),
                    );
                    ui.end_row();
                }

                wrapped_grid_label(ui, label_w, txt.prefs_mp_new);
                ui.add(
                    TextEdit::singleline(&mut state.mp_new)
                        .password(true)
                        .desired_width(input_w),
                );
                ui.end_row();

                wrapped_grid_label(ui, label_w, txt.prefs_mp_confirm);
                ui.add(
                    TextEdit::singleline(&mut state.mp_confirm)
                        .password(true)
                        .desired_width(input_w),
                );
                ui.end_row();
            });

        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            let can_set = !state.mp_new.is_empty();
            if icons::dialog_button(
                ui,
                Some(IconKind::Key),
                txt.prefs_mp_set_btn,
                DialogBtnStyle::Primary,
                can_set,
            )
            .clicked()
            {
                if state.mp_new != state.mp_confirm {
                    state.mp_status = Some((false, txt.prefs_mp_mismatch.to_string()));
                } else {
                    action = PreferencesAction::MasterPasswordChange {
                        current: state.mp_current.clone(),
                        new_password: state.mp_new.clone(),
                    };
                    state.mp_status = None;
                }
            }

            if has_master_password
                && icons::dialog_button(
                    ui,
                    Some(IconKind::Delete),
                    txt.prefs_mp_remove_btn,
                    DialogBtnStyle::Danger,
                    true,
                )
                .clicked()
            {
                action = PreferencesAction::MasterPasswordRemove {
                    current: state.mp_current.clone(),
                };
                state.mp_status = None;
            }
        });

        if let Some((ok, msg)) = &state.mp_status {
            status_banner(ui, *ok, msg);
        }
    });

    ui.add_space(8.0);
    white_box(ui, width, |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.horizontal(|ui| {
            icons::draw_icon(ui, IconKind::TerminalSsh, 14.0);
            ui.add(egui::Label::new(RichText::new(txt.prefs_custom_terminal).strong()).wrap());
        });
        ui.horizontal(|ui| {
            let edit_w = (ui.available_width() - 104.0).max(150.0);
            ui.add(
                TextEdit::singleline(&mut prefs.custom_terminal_path).desired_width(edit_w),
            );
            if icons::dialog_button(
                ui,
                Some(IconKind::FolderOpen),
                txt.btn_browse,
                DialogBtnStyle::Standard,
                true,
            )
            .clicked()
            {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    prefs.custom_terminal_path = path.to_string_lossy().into_owned();
                }
            }
        });

        ui.add_space(4.0);
        ui.separator();
        ui.add_space(4.0);

        if icons::dialog_button(
            ui,
            Some(IconKind::Cleanup),
            txt.prefs_open_cleanup,
            DialogBtnStyle::Standard,
            true,
        )
        .clicked()
        {
            action = PreferencesAction::OpenCleanup;
        }
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_prefs_page_is_environment() {
        let state = PreferencesDialogState::default();
        assert!(!state.open);
        assert_eq!(state.page, PrefsPage::Environment);
    }

    #[test]
    fn search_matches_en_and_vi_pages() {
        let en = UiText::for_lang(Lang::En);
        assert!(PrefsPage::SecurityStorage.matches_query("master password", en));
        assert!(PrefsPage::Logging.matches_query("xml", en));
        assert!(PrefsPage::Panels.matches_query("kilobytes", en));

        let vi = UiText::for_lang(Lang::Vi);
        assert!(PrefsPage::SecurityStorage.matches_query("mật khẩu chính", vi));
        assert!(PrefsPage::Editors.matches_query("tự xuống dòng", vi));
        assert!(PrefsPage::TransferQueue.matches_query("luồng truyền", vi));
        for txt in [en, vi] {
            let label = txt.prefs_transfer_reconnect.to_lowercase();
            assert!(PrefsPage::TransferQueue.matches_query(&label, txt));
        }
    }
}
