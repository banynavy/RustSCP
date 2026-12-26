use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::EditorEncoding;
use egui::{Color32, CornerRadius, FontId, RichText, ScrollArea, Sense, Stroke, TextEdit};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct EditorTabDoc {
    pub id: Uuid,
    pub owner_tab_id: Uuid,
    pub path: String,
    pub is_local: bool,
    pub content: String,
    pub original_content: String,
    pub encoding: EditorEncoding,
    pub use_crlf: bool,
    pub dirty: bool,
    pub find_query: String,
    pub replace_with: String,
    pub find_case_sensitive: bool,
    pub find_cursor: usize,
    pub find_status: Option<String>,
    pub goto_line_input: String,
    pub save_as_input: String,
    pub show_save_as: bool,
    pub confirm_discard: bool,
    pub scroll_to_line: Option<usize>,
}

pub struct MultiEditorState {
    pub open: bool,
    pub docs: Vec<EditorTabDoc>,
    pub active_idx: usize,
    pub show_find: bool,
    pub show_goto: bool,
    pub word_wrap: bool,
    pub show_line_numbers: bool,
    pub font_size: f32,
}

impl Default for MultiEditorState {
    fn default() -> Self {
        Self {
            open: false,
            docs: Vec::new(),
            active_idx: 0,
            show_find: false,
            show_goto: false,
            word_wrap: false,
            show_line_numbers: true,
            font_size: 13.0,
        }
    }
}

impl MultiEditorState {
    pub fn open_or_focus_doc(
        &mut self,
        owner_tab_id: Uuid,
        path: String,
        is_local: bool,
        content: String,
        encoding: EditorEncoding,
        use_crlf: bool,
    ) {
        if let Some(idx) = self.docs.iter().position(|d| {
            d.owner_tab_id == owner_tab_id && d.is_local == is_local && d.path == path
        }) {
            let doc = &mut self.docs[idx];
            doc.original_content = content.clone();
            doc.content = content;
            doc.encoding = encoding;
            doc.use_crlf = use_crlf;
            doc.dirty = false;
            doc.find_cursor = 0;
            doc.find_status = None;
            doc.confirm_discard = false;
            doc.show_save_as = false;
            doc.scroll_to_line = None;
            self.active_idx = idx;
            self.open = true;
            return;
        }

        let save_as_input = path.clone();
        let original_content = content.clone();
        self.docs.push(EditorTabDoc {
            id: Uuid::new_v4(),
            owner_tab_id,
            path,
            is_local,
            content,
            original_content,
            encoding,
            use_crlf,
            dirty: false,
            find_query: String::new(),
            replace_with: String::new(),
            find_case_sensitive: false,
            find_cursor: 0,
            find_status: None,
            goto_line_input: String::new(),
            save_as_input,
            show_save_as: false,
            confirm_discard: false,
            scroll_to_line: None,
        });
        self.active_idx = self.docs.len() - 1;
        self.open = true;
    }

    pub fn mark_saved(&mut self, owner_tab_id: Uuid, path: &str, is_local: bool) {
        for doc in &mut self.docs {
            if doc.owner_tab_id == owner_tab_id && doc.is_local == is_local && doc.path == path {
                doc.original_content = doc.content.clone();
                doc.dirty = false;
                doc.confirm_discard = false;
            }
        }
    }

    pub fn close_docs_for_tab(&mut self, tab_id: Uuid) {
        let active_id = self.docs.get(self.active_idx).map(|d| d.id);
        self.docs.retain(|d| d.owner_tab_id != tab_id);
        if self.docs.is_empty() {
            self.active_idx = 0;
            self.open = false;
        } else if let Some(aid) = active_id {
            if let Some(new_idx) = self.docs.iter().position(|d| d.id == aid) {
                self.active_idx = new_idx;
            } else {
                self.active_idx = self.active_idx.min(self.docs.len() - 1);
            }
        } else {
            self.active_idx = self.active_idx.min(self.docs.len() - 1);
        }
    }
}

pub enum MultiEditorAction {
    None,
    Save {
        tab_id: Uuid,
        path: String,
        is_local: bool,
        content: String,
        encoding: EditorEncoding,
    },
    Reload {
        tab_id: Uuid,
        path: String,
        is_local: bool,
        encoding: EditorEncoding,
    },
    OpenExternal {
        tab_id: Uuid,
        path: String,
        is_local: bool,
    },
}

fn file_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(path)
}

fn encoding_label(encoding: EditorEncoding, txt: &UiText) -> &'static str {
    match encoding {
        EditorEncoding::Utf8 => txt.ed_enc_utf8,
        EditorEncoding::Utf8Bom => txt.ed_enc_utf8_bom,
        EditorEncoding::Windows1252 => txt.ed_enc_ansi,
    }
}

fn normalize_eol(text: &str, use_crlf: bool) -> String {
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    if use_crlf {
        lf.replace('\n', "\r\n")
    } else {
        lf
    }
}

fn count_lines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count() + 1
}

fn byte_offset_to_line(text: &str, byte_offset: usize) -> usize {
    let mut end = byte_offset.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].bytes().filter(|&b| b == b'\n').count() + 1
}

/// UTF-8-safe non-overlapping match finder supporting both case-sensitive and
/// Unicode case-insensitive searches. Every returned `(start, end)` pair is
/// guaranteed to fall on valid UTF-8 character boundaries of `haystack`.
fn find_all_matches(haystack: &str, needle: &str, case_sensitive: bool) -> Vec<(usize, usize)> {
    if needle.is_empty() || haystack.is_empty() {
        return Vec::new();
    }
    if case_sensitive {
        return haystack
            .match_indices(needle)
            .map(|(start, matched)| (start, start + matched.len()))
            .collect();
    }

    let needle_lower: Vec<char> = needle.chars().flat_map(|c| c.to_lowercase()).collect();
    if needle_lower.is_empty() {
        return Vec::new();
    }

    let mut hay_lower: Vec<(char, usize, usize)> = Vec::with_capacity(haystack.len());
    for (byte_idx, ch) in haystack.char_indices() {
        let end_byte = byte_idx + ch.len_utf8();
        for lc in ch.to_lowercase() {
            hay_lower.push((lc, byte_idx, end_byte));
        }
    }

    let nlen = needle_lower.len();
    if hay_lower.len() < nlen {
        return Vec::new();
    }

    let mut matches: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i + nlen <= hay_lower.len() {
        let mut matched = true;
        for j in 0..nlen {
            if hay_lower[i + j].0 != needle_lower[j] {
                matched = false;
                break;
            }
        }
        if matched {
            let start_byte = hay_lower[i].1;
            let end_byte = hay_lower[i + nlen - 1].2;
            if matches
                .last()
                .is_none_or(|&(_, prev_end)| start_byte >= prev_end)
            {
                matches.push((start_byte, end_byte));
            }
            i += nlen;
        } else {
            i += 1;
        }
    }
    matches
}

fn find_next_cyclic(matches: &[(usize, usize)], cursor: usize) -> Option<(usize, usize, usize)> {
    if matches.is_empty() {
        return None;
    }
    if let Some((idx, &(s, e))) = matches
        .iter()
        .enumerate()
        .find(|(_, &(s, _))| s >= cursor)
    {
        Some((idx, s, e))
    } else {
        let (s, e) = matches[0];
        Some((0, s, e))
    }
}

fn centered_editor_pos(ctx: &egui::Context, width: f32, height: f32) -> egui::Pos2 {
    let rect = ctx.content_rect();
    egui::pos2(
        (rect.center().x - width * 0.5).max(16.0),
        (rect.center().y - height * 0.5).max(36.0),
    )
}

fn editor_box<R>(
    ui: &mut egui::Ui,
    margin: egui::Margin,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let border = if ui.visuals().dark_mode {
        Color32::from_rgb(69, 69, 69)
    } else {
        Color32::from_rgb(189, 189, 189)
    };
    egui::Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(margin)
        .show(ui, add_contents)
}

fn inline_bar_frame<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let border = if ui.visuals().dark_mode {
        Color32::from_rgb(66, 66, 70)
    } else {
        Color32::from_rgb(196, 196, 196)
    };
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, add_contents)
}

fn local_badge_pill(ui: &mut egui::Ui, label: &str) {
    let dark = ui.visuals().dark_mode;
    let fill = if dark {
        Color32::from_rgb(28, 52, 74)
    } else {
        Color32::from_rgb(225, 240, 255)
    };
    let border = if dark {
        Color32::from_rgb(56, 112, 162)
    } else {
        Color32::from_rgb(138, 186, 228)
    };
    let fg = if dark {
        Color32::from_rgb(188, 224, 255)
    } else {
        Color32::from_rgb(10, 82, 146)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(egui::Margin::symmetric(4, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(label).small().color(fg));
        });
}

fn remove_doc_at(state: &mut MultiEditorState, idx: usize) {
    if idx >= state.docs.len() {
        return;
    }
    state.docs.remove(idx);
    if state.docs.is_empty() {
        state.active_idx = 0;
        state.open = false;
    } else if idx < state.active_idx {
        state.active_idx = state.active_idx.saturating_sub(1);
    } else {
        state.active_idx = state.active_idx.min(state.docs.len() - 1);
    }
}

pub fn show_multi_editor_window(
    ctx: &egui::Context,
    state: &mut MultiEditorState,
    txt: &UiText,
) -> MultiEditorAction {
    if !state.open || state.docs.is_empty() {
        if state.docs.is_empty() {
            state.open = false;
        }
        return MultiEditorAction::None;
    }

    state.active_idx = state.active_idx.min(state.docs.len() - 1);
    state.font_size = state.font_size.clamp(9.0, 24.0);

    let active_basename = file_basename(&state.docs[state.active_idx].path).to_string();
    let active_dirty = state.docs[state.active_idx].dirty;
    let window_title = if active_dirty {
        format!("{} — *{active_basename}", txt.editor_title)
    } else {
        format!("{} — {active_basename}", txt.editor_title)
    };

    let mut action = MultiEditorAction::None;
    let mut window_open = state.open;
    let mut discard_active_tab = false;

    egui::Window::new(window_title)
        .id(egui::Id::new("winscp_multi_editor_window_v1"))
        .open(&mut window_open)
        .default_pos(centered_editor_pos(ctx, 840.0, 580.0))
        .default_size([840.0, 580.0])
        .min_size([600.0, 400.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            // ── 1. Multi-Document Tab Bar ─────────────────────────────────
            let mut select_idx: Option<usize> = None;
            let mut close_idx: Option<usize> = None;
            let mut prompt_discard_idx: Option<usize> = None;

            let dark = ui.visuals().dark_mode;
            let tab_strip_bg = if dark {
                Color32::from_rgb(32, 32, 34)
            } else {
                Color32::from_rgb(230, 230, 232)
            };
            let tab_border = if dark {
                Color32::from_rgb(64, 64, 68)
            } else {
                Color32::from_rgb(186, 186, 190)
            };

            egui::Frame::new()
                .fill(tab_strip_bg)
                .stroke(Stroke::new(1.0, tab_border))
                .corner_radius(CornerRadius::same(2))
                .inner_margin(egui::Margin::symmetric(4, 3))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ScrollArea::horizontal()
                        .id_salt("multi_editor_tab_bar_scroll")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;
                                for (idx, doc) in state.docs.iter().enumerate() {
                                    let is_active = idx == state.active_idx;
                                    let bg = if is_active {
                                        ui.visuals().extreme_bg_color
                                    } else if dark {
                                        Color32::from_rgb(44, 44, 48)
                                    } else {
                                        Color32::from_rgb(218, 218, 222)
                                    };
                                    let stroke = if is_active {
                                        Stroke::new(1.0, Color32::from_rgb(0, 120, 215))
                                    } else {
                                        Stroke::new(1.0, tab_border)
                                    };

                                    let mut close_rect = egui::Rect::NOTHING;
                                    let tab_frame = egui::Frame::new()
                                        .fill(bg)
                                        .stroke(stroke)
                                        .corner_radius(CornerRadius::same(2))
                                        .inner_margin(egui::Margin::symmetric(6, 3))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                icons::draw_icon(ui, IconKind::FileText, 13.0);

                                                let base = file_basename(&doc.path);
                                                let tab_label = if doc.dirty {
                                                    format!("*{base}")
                                                } else {
                                                    base.to_string()
                                                };
                                                let lbl_text = if is_active {
                                                    RichText::new(tab_label).strong()
                                                } else {
                                                    RichText::new(tab_label)
                                                        .color(ui.visuals().weak_text_color())
                                                };
                                                ui.add(
                                                    egui::Label::new(lbl_text).selectable(false),
                                                );

                                                if doc.is_local {
                                                    local_badge_pill(ui, txt.ed_local_badge);
                                                }

                                                let close_resp = icons::close_tab_button(
                                                    ui,
                                                    txt.act_close_tab,
                                                );
                                                close_rect = close_resp.rect;
                                                if close_resp.clicked() {
                                                    if doc.dirty {
                                                        prompt_discard_idx = Some(idx);
                                                    } else {
                                                        close_idx = Some(idx);
                                                    }
                                                }
                                            });
                                        });

                                    let tab_rect = tab_frame.response.rect;
                                    let clickable_rect = egui::Rect::from_min_max(
                                        tab_rect.min,
                                        egui::pos2(
                                            (close_rect.min.x - 2.0).max(tab_rect.min.x),
                                            tab_rect.max.y,
                                        ),
                                    );
                                    let bg_click = ui
                                        .interact(
                                            clickable_rect,
                                            ui.make_persistent_id(("multi_editor_tab_bg", doc.id)),
                                            Sense::click(),
                                        )
                                        .on_hover_text(&doc.path);
                                    if bg_click.clicked() {
                                        select_idx = Some(idx);
                                    }
                                    if bg_click.middle_clicked() {
                                        if doc.dirty {
                                            prompt_discard_idx = Some(idx);
                                        } else {
                                            close_idx = Some(idx);
                                        }
                                    }

                                    // Top accent bar for active tab
                                    if is_active {
                                        ui.painter().line_segment(
                                            [
                                                egui::pos2(tab_rect.min.x + 1.0, tab_rect.min.y + 1.0),
                                                egui::pos2(tab_rect.max.x - 1.0, tab_rect.min.y + 1.0),
                                            ],
                                            Stroke::new(2.0, Color32::from_rgb(0, 120, 215)),
                                        );
                                    }
                                }
                            });
                        });
                });

            if let Some(idx) = prompt_discard_idx {
                if idx < state.docs.len() {
                    state.active_idx = idx;
                    state.docs[idx].confirm_discard = true;
                }
            } else if let Some(idx) = close_idx {
                remove_doc_at(state, idx);
                if state.docs.is_empty() {
                    return;
                }
            } else if let Some(idx) = select_idx {
                if idx < state.docs.len() {
                    state.active_idx = idx;
                }
            }

            state.active_idx = state.active_idx.min(state.docs.len() - 1);

            let MultiEditorState {
                docs,
                active_idx,
                show_find,
                show_goto,
                word_wrap,
                show_line_numbers,
                font_size,
                ..
            } = state;
            let doc = &mut docs[*active_idx];

            // ── 2. Keyboard Shortcuts (gated on top layer) ────────────────
            let is_top = ctx.top_layer_id() == Some(ui.layer_id());
            let mut save_now = false;
            let mut reload_now = false;
            let mut just_opened_find = false;
            let mut just_opened_goto = false;
            let mut just_opened_save_as = false;
            let mut focus_editor = false;

            if is_top {
                let (ctrl_s, ctrl_f, ctrl_g, ctrl_r, esc) = ui.input(|i| {
                    let cmd = (i.modifiers.ctrl || i.modifiers.command) && !i.modifiers.alt;
                    (
                        cmd && i.key_pressed(egui::Key::S),
                        cmd && i.key_pressed(egui::Key::F),
                        cmd && i.key_pressed(egui::Key::G),
                        cmd && i.key_pressed(egui::Key::R),
                        i.key_pressed(egui::Key::Escape),
                    )
                });
                if ctrl_s {
                    save_now = true;
                }
                if ctrl_f {
                    *show_find = !*show_find;
                    if *show_find {
                        just_opened_find = true;
                    }
                }
                if ctrl_g {
                    *show_goto = !*show_goto;
                    if *show_goto {
                        just_opened_goto = true;
                    }
                }
                if ctrl_r {
                    reload_now = true;
                }
                if esc {
                    if doc.show_save_as {
                        doc.show_save_as = false;
                    } else if *show_goto {
                        *show_goto = false;
                    } else if *show_find {
                        *show_find = false;
                    }
                }
            }

            // ── 3. Toolbar (horizontal_wrapped so it never clips) ─────────
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);

                let save_tip = format!(
                    "{} (Ctrl+S)",
                    if doc.is_local {
                        txt.btn_save
                    } else {
                        txt.editor_save_remote
                    }
                );
                if icons::icon_toggle_button(ui, IconKind::Save, txt.btn_save, &save_tip, doc.dirty)
                    .clicked()
                {
                    save_now = true;
                }

                if icons::icon_toggle_button(
                    ui,
                    IconKind::Save,
                    txt.ed_save_as,
                    txt.ed_save_as,
                    doc.show_save_as,
                )
                .clicked()
                {
                    doc.show_save_as = !doc.show_save_as;
                    if doc.show_save_as {
                        doc.save_as_input = doc.path.clone();
                        just_opened_save_as = true;
                    }
                }

                let reload_tip = format!("{} (Ctrl+R)", txt.ed_reload);
                if icons::icon_button(ui, IconKind::Refresh, txt.ed_reload, &reload_tip).clicked() {
                    reload_now = true;
                }

                if icons::icon_button(
                    ui,
                    IconKind::ExternalOpen,
                    txt.editor_open_external,
                    txt.editor_open_external,
                )
                .clicked()
                {
                    action = MultiEditorAction::OpenExternal {
                        tab_id: doc.owner_tab_id,
                        path: doc.path.clone(),
                        is_local: doc.is_local,
                    };
                }

                ui.separator();

                if icons::icon_toggle_button(
                    ui,
                    IconKind::Find,
                    txt.ed_find_placeholder,
                    "Ctrl+F",
                    *show_find,
                )
                .clicked()
                {
                    *show_find = !*show_find;
                    if *show_find {
                        just_opened_find = true;
                    }
                }

                if icons::icon_toggle_button(
                    ui,
                    IconKind::ArrowDown,
                    txt.ed_goto_line,
                    "Ctrl+G",
                    *show_goto,
                )
                .clicked()
                {
                    *show_goto = !*show_goto;
                    if *show_goto {
                        just_opened_goto = true;
                    }
                }

                ui.separator();

                if icons::icon_toggle_button(
                    ui,
                    IconKind::FileText,
                    txt.ed_wrap,
                    txt.prefs_ed_wrap,
                    *word_wrap,
                )
                .clicked()
                {
                    *word_wrap = !*word_wrap;
                }

                if icons::icon_toggle_button(
                    ui,
                    IconKind::FileCode,
                    txt.ed_line_nums,
                    txt.prefs_ed_line_nums,
                    *show_line_numbers,
                )
                .clicked()
                {
                    *show_line_numbers = !*show_line_numbers;
                }

                if ui
                    .add_enabled(*font_size > 9.0, egui::Button::new("A-"))
                    .on_hover_text(txt.prefs_ed_font_size)
                    .clicked()
                {
                    *font_size = (*font_size - 1.0).clamp(9.0, 24.0);
                }
                if ui
                    .add_enabled(*font_size < 24.0, egui::Button::new("A+"))
                    .on_hover_text(txt.prefs_ed_font_size)
                    .clicked()
                {
                    *font_size = (*font_size + 1.0).clamp(9.0, 24.0);
                }

                ui.separator();

                egui::ComboBox::from_id_salt(("multi_editor_encoding", doc.id))
                    .width(136.0)
                    .selected_text(encoding_label(doc.encoding, txt))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut doc.encoding,
                            EditorEncoding::Utf8,
                            txt.ed_enc_utf8,
                        );
                        ui.selectable_value(
                            &mut doc.encoding,
                            EditorEncoding::Utf8Bom,
                            txt.ed_enc_utf8_bom,
                        );
                        ui.selectable_value(
                            &mut doc.encoding,
                            EditorEncoding::Windows1252,
                            txt.ed_enc_ansi,
                        );
                    });

                let eol_label = if doc.use_crlf { "CRLF" } else { "LF" };
                if ui
                    .button(format!("{} {eol_label}", txt.ed_line_ending))
                    .clicked()
                {
                    doc.use_crlf = !doc.use_crlf;
                    doc.content = normalize_eol(&doc.content, doc.use_crlf);
                }
            });

            if save_now {
                let normalized = normalize_eol(&doc.content, doc.use_crlf);
                doc.content = normalized.clone();
                action = MultiEditorAction::Save {
                    tab_id: doc.owner_tab_id,
                    path: doc.path.clone(),
                    is_local: doc.is_local,
                    content: normalized,
                    encoding: doc.encoding,
                };
            } else if reload_now {
                action = MultiEditorAction::Reload {
                    tab_id: doc.owner_tab_id,
                    path: doc.path.clone(),
                    is_local: doc.is_local,
                    encoding: doc.encoding,
                };
            }

            // ── 4. Inline Bars ────────────────────────────────────────────

            // 4a. Unsaved Discard Guard
            if doc.confirm_discard && doc.dirty {
                ui.add_space(4.0);
                let warn_fill = if dark {
                    Color32::from_rgb(66, 52, 18)
                } else {
                    Color32::from_rgb(255, 248, 225)
                };
                egui::Frame::new()
                    .fill(warn_fill)
                    .stroke(Stroke::new(1.0, Color32::from_rgb(214, 158, 46)))
                    .corner_radius(CornerRadius::same(2))
                    .inner_margin(egui::Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            icons::draw_icon(ui, IconKind::Warning, 16.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(txt.ed_unsaved_confirm).small().strong(),
                                )
                                .wrap(),
                            );
                            if icons::dialog_button(
                                ui,
                                Some(IconKind::Delete),
                                txt.ed_discard,
                                DialogBtnStyle::Danger,
                                true,
                            )
                            .clicked()
                            {
                                doc.confirm_discard = false;
                                discard_active_tab = true;
                            }
                            if icons::dialog_button(
                                ui,
                                None,
                                txt.ed_keep_editing,
                                DialogBtnStyle::Standard,
                                true,
                            )
                            .clicked()
                            {
                                doc.confirm_discard = false;
                            }
                        });
                    });
            }

            // 4b. Save As Bar
            if doc.show_save_as {
                ui.add_space(4.0);
                inline_bar_frame(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        icons::draw_icon(ui, IconKind::Save, 14.0);
                        ui.label(RichText::new(txt.ed_save_as).strong());
                        let input_w = (ui.available_width() - 220.0).clamp(180.0, 460.0);
                        let resp = ui.add(
                            TextEdit::singleline(&mut doc.save_as_input)
                                .desired_width(input_w),
                        );
                        if just_opened_save_as {
                            resp.request_focus();
                        }
                        let enter = resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let target_path = doc.save_as_input.trim().to_string();
                        let can_save = !target_path.is_empty();
                        if icons::dialog_button(
                            ui,
                            Some(IconKind::Save),
                            txt.btn_save,
                            DialogBtnStyle::Primary,
                            can_save,
                        )
                        .clicked()
                            || (enter && can_save)
                        {
                            doc.path = target_path.clone();
                            doc.show_save_as = false;
                            let normalized = normalize_eol(&doc.content, doc.use_crlf);
                            doc.content = normalized.clone();
                            action = MultiEditorAction::Save {
                                tab_id: doc.owner_tab_id,
                                path: target_path,
                                is_local: doc.is_local,
                                content: normalized,
                                encoding: doc.encoding,
                            };
                        }
                        if icons::dialog_button(
                            ui,
                            None,
                            txt.btn_cancel,
                            DialogBtnStyle::Standard,
                            true,
                        )
                        .clicked()
                        {
                            doc.show_save_as = false;
                        }
                    });
                });
            }

            // 4c. Go to Line Bar
            let total_lines_before = count_lines(&doc.content);
            if *show_goto {
                ui.add_space(4.0);
                inline_bar_frame(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        icons::draw_icon(ui, IconKind::ArrowDown, 14.0);
                        ui.label(RichText::new(txt.ed_goto_prompt).strong());
                        let resp = ui.add(
                            TextEdit::singleline(&mut doc.goto_line_input).desired_width(90.0),
                        );
                        if just_opened_goto {
                            resp.request_focus();
                        }
                        let enter = resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let parsed = doc.goto_line_input.trim().parse::<usize>().ok();
                        let valid = parsed.is_some_and(|n| n >= 1);
                        if icons::dialog_button(
                            ui,
                            None,
                            txt.find_go_to,
                            DialogBtnStyle::Primary,
                            valid,
                        )
                        .clicked()
                            || (enter && valid)
                        {
                            if let Some(line) = parsed {
                                let clamped = line.clamp(1, total_lines_before);
                                doc.scroll_to_line = Some(clamped);
                                focus_editor = true;
                            }
                        }
                        ui.label(
                            RichText::new(format!("(1..={total_lines_before})"))
                                .small()
                                .monospace()
                                .color(ui.visuals().weak_text_color()),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if icons::clear_inline_button(ui, txt.btn_close).clicked() {
                                *show_goto = false;
                            }
                        });
                    });
                });
            }

            // 4d. Find & Replace Bar
            if *show_find {
                ui.add_space(4.0);
                inline_bar_frame(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let find_resp = ui.add(
                            TextEdit::singleline(&mut doc.find_query)
                                .hint_text(txt.ed_find_placeholder)
                                .desired_width(155.0),
                        );
                        if just_opened_find {
                            find_resp.request_focus();
                        }
                        if find_resp.changed() {
                            doc.find_cursor = 0;
                            doc.find_status = None;
                        }
                        let find_enter = find_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if ui
                            .checkbox(&mut doc.find_case_sensitive, txt.find_case_sensitive)
                            .changed()
                        {
                            doc.find_cursor = 0;
                            doc.find_status = None;
                        }

                        let matches = find_all_matches(
                            &doc.content,
                            &doc.find_query,
                            doc.find_case_sensitive,
                        );
                        let has_query = !doc.find_query.is_empty();
                        let has_matches = has_query && !matches.is_empty();

                        if ui
                            .add_enabled(has_query, egui::Button::new(txt.ed_find_next))
                            .clicked()
                            || (find_enter && has_query)
                        {
                            if let Some((m_idx, start, end)) =
                                find_next_cyclic(&matches, doc.find_cursor)
                            {
                                doc.find_cursor = end;
                                let line_no = byte_offset_to_line(&doc.content, start);
                                doc.find_status =
                                    Some(format!("{}/{} (L{line_no})", m_idx + 1, matches.len()));
                                doc.scroll_to_line = Some(line_no);
                            } else {
                                doc.find_cursor = 0;
                                doc.find_status = Some("0/0".to_string());
                            }
                        }

                        let status_display = if !has_query {
                            String::new()
                        } else if let Some(st) = &doc.find_status {
                            st.clone()
                        } else if matches.is_empty() {
                            "0/0".to_string()
                        } else {
                            format!("{}", matches.len())
                        };
                        if !status_display.is_empty() {
                            ui.label(
                                RichText::new(status_display)
                                    .small()
                                    .monospace()
                                    .color(ui.visuals().weak_text_color()),
                            );
                        }

                        ui.separator();

                        ui.add(
                            TextEdit::singleline(&mut doc.replace_with)
                                .hint_text(txt.ed_replace_placeholder)
                                .desired_width(145.0),
                        );

                        if ui
                            .add_enabled(has_matches, egui::Button::new(txt.ed_replace))
                            .clicked()
                        {
                            let target = matches
                                .iter()
                                .copied()
                                .find(|&(_, e)| e == doc.find_cursor)
                                .or_else(|| {
                                    find_next_cyclic(&matches, doc.find_cursor)
                                        .map(|(_, s, e)| (s, e))
                                });
                            if let Some((start, end)) = target {
                                doc.content.replace_range(start..end, &doc.replace_with);
                                let after = start + doc.replace_with.len();
                                let updated = find_all_matches(
                                    &doc.content,
                                    &doc.find_query,
                                    doc.find_case_sensitive,
                                );
                                if let Some((m_idx, next_s, next_e)) =
                                    find_next_cyclic(&updated, after)
                                {
                                    doc.find_cursor = next_e;
                                    let line_no = byte_offset_to_line(&doc.content, next_s);
                                    doc.find_status = Some(format!(
                                        "{}/{} (L{line_no})",
                                        m_idx + 1,
                                        updated.len()
                                    ));
                                    doc.scroll_to_line = Some(line_no);
                                } else {
                                    doc.find_cursor = after.min(doc.content.len());
                                    doc.find_status = Some("0/0".to_string());
                                }
                            }
                        }

                        if ui
                            .add_enabled(has_matches, egui::Button::new(txt.ed_replace_all))
                            .clicked()
                        {
                            let replaced_count = matches.len();
                            let mut out = String::with_capacity(doc.content.len());
                            let mut last = 0;
                            for (s, e) in &matches {
                                out.push_str(&doc.content[last..*s]);
                                out.push_str(&doc.replace_with);
                                last = *e;
                            }
                            out.push_str(&doc.content[last..]);
                            doc.content = out;
                            doc.find_cursor = 0;
                            doc.find_status = Some(format!("0/{replaced_count}"));
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if icons::clear_inline_button(ui, txt.btn_close).clicked() {
                                *show_find = false;
                            }
                        });
                    });
                });
            }

            // ── 5. Editor Body (Synced ScrollArea + Optional Line Gutter) ─
            ui.add_space(6.0);
            let body_h = (ui.available_height() - 34.0).max(140.0);
            let font_id = FontId::monospace(*font_size);
            let sample_galley =
                ui.painter()
                    .layout_no_wrap("M".to_owned(), font_id.clone(), Color32::TRANSPARENT);
            let row_height = sample_galley.size().y.max(*font_size);
            let char_width = sample_galley.size().x.max(*font_size * 0.6);

            let line_count_for_gutter = count_lines(&doc.content);
            let gutter_digits = line_count_for_gutter.to_string().len().max(3);
            let gutter_w = ((gutter_digits as f32) * char_width + 14.0).ceil();

            let pending_scroll_line = doc.scroll_to_line.take();

            editor_box(ui, egui::Margin::same(0), |ui| {
                let viewport_w = ui.available_width().max(240.0);
                let scroll_area = if *word_wrap {
                    ScrollArea::vertical()
                } else {
                    ScrollArea::both()
                };

                scroll_area
                    .id_salt(("multi_editor_scroll", doc.id))
                    .max_height(body_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;

                            if *show_line_numbers {
                                let gutter_bg = if dark {
                                    Color32::from_rgb(35, 35, 38)
                                } else {
                                    Color32::from_rgb(245, 245, 247)
                                };
                                let gutter_sep = if dark {
                                    Color32::from_rgb(58, 58, 62)
                                } else {
                                    Color32::from_rgb(218, 218, 222)
                                };
                                let gutter_fg = if dark {
                                    Color32::from_rgb(134, 134, 140)
                                } else {
                                    Color32::from_rgb(120, 124, 132)
                                };

                                let mut gutter_text = String::with_capacity(
                                    line_count_for_gutter * (gutter_digits + 1),
                                );
                                for ln in 1..=line_count_for_gutter {
                                    if ln > 1 {
                                        gutter_text.push('\n');
                                    }
                                    use std::fmt::Write as _;
                                    let _ = write!(&mut gutter_text, "{ln:>gutter_digits$}");
                                }

                                let gutter_resp = egui::Frame::new()
                                    .fill(gutter_bg)
                                    .inner_margin(egui::Margin {
                                        left: 6,
                                        right: 8,
                                        top: 4,
                                        bottom: 4,
                                    })
                                    .show(ui, |ui| {
                                        ui.set_min_width((gutter_w - 14.0).max(20.0));
                                        ui.set_min_height((body_h - 8.0).max(120.0));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(gutter_text)
                                                    .font(font_id.clone())
                                                    .color(gutter_fg),
                                            )
                                            .selectable(false),
                                        );
                                    })
                                    .response;

                                ui.painter().line_segment(
                                    [
                                        egui::pos2(gutter_resp.rect.max.x, gutter_resp.rect.min.y),
                                        egui::pos2(gutter_resp.rect.max.x, gutter_resp.rect.max.y),
                                    ],
                                    Stroke::new(1.0, gutter_sep),
                                );
                            }

                            let text_desired_w = if *word_wrap {
                                f32::INFINITY
                            } else {
                                let max_chars = doc
                                    .content
                                    .split('\n')
                                    .map(|line| line.trim_end_matches('\r').chars().count())
                                    .max()
                                    .unwrap_or(0);
                                let content_w = (max_chars as f32) * char_width + 64.0;
                                let min_w = if *show_line_numbers {
                                    (viewport_w - gutter_w - 16.0).max(200.0)
                                } else {
                                    (viewport_w - 16.0).max(200.0)
                                };
                                content_w.max(min_w)
                            };

                            let min_rows = ((body_h / row_height).floor() as usize).max(16);

                            let te_resp = egui::Frame::new()
                                .inner_margin(egui::Margin::same(4))
                                .show(ui, |ui| {
                                    ui.push_id(doc.id, |ui| {
                                        ui.add(
                                            TextEdit::multiline(&mut doc.content)
                                                .code_editor()
                                                .font(font_id.clone())
                                                .frame(egui::Frame::NONE)
                                                .desired_width(text_desired_w)
                                                .desired_rows(min_rows),
                                        )
                                    })
                                    .inner
                                })
                                .inner;

                            if focus_editor {
                                te_resp.request_focus();
                            }

                            if let Some(target_line) = pending_scroll_line {
                                let target_y = te_resp.rect.min.y
                                    + (target_line.saturating_sub(1) as f32) * row_height;
                                let target_rect = egui::Rect::from_min_size(
                                    egui::pos2(te_resp.rect.min.x, target_y),
                                    egui::vec2(16.0, row_height),
                                );
                                ui.scroll_to_rect(target_rect, Some(egui::Align::Center));
                            }
                        });
                    });
            });

            // Recompute dirty state after editing
            doc.dirty = doc.content != doc.original_content;
            if !doc.dirty {
                doc.confirm_discard = false;
            }

            let line_count = count_lines(&doc.content);
            let char_count = doc.content.chars().count();

            // ── 6. Status Bar ─────────────────────────────────────────────
            ui.add_space(5.0);
            ui.separator();
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;

                    if doc.dirty {
                        let fill = if dark {
                            Color32::from_rgb(66, 52, 18)
                        } else {
                            Color32::from_rgb(255, 248, 225)
                        };
                        let fg = if dark {
                            Color32::from_rgb(246, 198, 72)
                        } else {
                            Color32::from_rgb(162, 104, 0)
                        };
                        egui::Frame::new()
                            .fill(fill)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(214, 158, 46)))
                            .corner_radius(CornerRadius::same(2))
                            .inner_margin(egui::Margin::symmetric(5, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("● {}", txt.editor_modified))
                                        .small()
                                        .strong()
                                        .color(fg),
                                );
                            });
                    }

                    let eol_str = if doc.use_crlf { "CRLF" } else { "LF" };
                    ui.label(
                        RichText::new(eol_str)
                            .small()
                            .monospace()
                            .color(ui.visuals().weak_text_color()),
                    );

                    ui.label(
                        RichText::new(encoding_label(doc.encoding, txt))
                            .small()
                            .color(ui.visuals().weak_text_color()),
                    );

                    ui.label(
                        RichText::new(format!(
                            "{}: {} | {}: {}",
                            txt.editor_lines, line_count, txt.editor_chars, char_count
                        ))
                        .small()
                        .color(ui.visuals().weak_text_color()),
                    );

                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if doc.is_local {
                            local_badge_pill(ui, txt.ed_local_badge);
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(&doc.path)
                                    .small()
                                    .monospace()
                                    .color(ui.visuals().weak_text_color()),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&doc.path);
                    });
                });
            });
        });

    if discard_active_tab && !state.docs.is_empty() {
        let idx = state.active_idx;
        remove_doc_at(state, idx);
    }

    if !state.docs.is_empty() && !window_open {
        if let Some(dirty_idx) = state.docs.iter().position(|d| d.dirty) {
            if !state.docs[state.active_idx].dirty {
                state.active_idx = dirty_idx;
            }
            state.docs[state.active_idx].confirm_discard = true;
            state.open = true;
        } else {
            state.docs.clear();
            state.active_idx = 0;
            state.open = false;
        }
    }

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_state_matches_contract() {
        let state = MultiEditorState::default();
        assert!(!state.open);
        assert!(state.docs.is_empty());
        assert_eq!(state.active_idx, 0);
        assert!(state.show_line_numbers);
        assert!((state.font_size - 13.0).abs() < f32::EPSILON);
    }

    #[test]
    fn open_focus_mark_saved_and_close_for_tab() {
        let mut state = MultiEditorState::default();
        let tab1 = Uuid::new_v4();
        let tab2 = Uuid::new_v4();

        state.open_or_focus_doc(
            tab1,
            "/etc/hosts".to_string(),
            false,
            "127.0.0.1 localhost\n".to_string(),
            EditorEncoding::Utf8,
            false,
        );
        state.open_or_focus_doc(
            tab2,
            r"C:\work\notes.txt".to_string(),
            true,
            "hello\r\nworld".to_string(),
            EditorEncoding::Utf8Bom,
            true,
        );
        assert!(state.open);
        assert_eq!(state.docs.len(), 2);
        assert_eq!(state.active_idx, 1);

        // Re-opening existing doc focuses it rather than duplicating.
        state.open_or_focus_doc(
            tab1,
            "/etc/hosts".to_string(),
            false,
            "updated".to_string(),
            EditorEncoding::Utf8,
            false,
        );
        assert_eq!(state.docs.len(), 2);
        assert_eq!(state.active_idx, 0);
        assert_eq!(state.docs[0].content, "updated");
        assert!(!state.docs[0].dirty);

        // Edit and mark_saved.
        state.docs[0].content.push_str("\nmore");
        state.docs[0].dirty = true;
        state.docs[0].confirm_discard = true;
        state.mark_saved(tab1, "/etc/hosts", false);
        assert!(!state.docs[0].dirty);
        assert!(!state.docs[0].confirm_discard);
        assert_eq!(state.docs[0].original_content, "updated\nmore");

        // Close docs for tab1 -> tab2 remains active.
        state.close_docs_for_tab(tab1);
        assert_eq!(state.docs.len(), 1);
        assert_eq!(state.active_idx, 0);
        assert_eq!(state.docs[0].owner_tab_id, tab2);
        assert!(state.open);

        // Close docs for tab2 -> window closes.
        state.close_docs_for_tab(tab2);
        assert!(state.docs.is_empty());
        assert!(!state.open);
    }

    #[test]
    fn eol_normalization_handles_mixed_endings() {
        let mixed = "a\r\nb\nc\rd";
        assert_eq!(normalize_eol(mixed, false), "a\nb\nc\nd");
        assert_eq!(normalize_eol(mixed, true), "a\r\nb\r\nc\r\nd");
    }

    #[test]
    fn utf8_safe_case_insensitive_search() {
        let text = "Xin chào Tiếng Việt — tiếng việt!";
        let matches = find_all_matches(text, "TIẾNG VIỆT", false);
        assert_eq!(matches.len(), 2);
        for (s, e) in &matches {
            assert!(text.is_char_boundary(*s));
            assert!(text.is_char_boundary(*e));
        }
        assert_eq!(&text[matches[0].0..matches[0].1], "Tiếng Việt");
        assert_eq!(&text[matches[1].0..matches[1].1], "tiếng việt");
    }

    #[test]
    fn file_basename_extracts_posix_and_windows() {
        assert_eq!(file_basename("/var/log/nginx.conf"), "nginx.conf");
        assert_eq!(file_basename(r"C:\Users\Admin\test.rs"), "test.rs");
        assert_eq!(file_basename("plain.txt"), "plain.txt");
    }
}
