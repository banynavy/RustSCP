use crate::app::{shown_name, shown_text};
use crate::dialog_keys::{dialog_keys, question_keys};
use crate::dialogs::centered_window_pos;
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::{
    OverwritePromptKind, OverwritePromptRequest, QueueOnceEmptyAction, RelocateOp,
};
use chrono::{DateTime, Local};
use egui::{Color32, CornerRadius, RichText, ScrollArea, Stroke, TextEdit};
use rscp_core::{
    format_size, OverwriteChoice, SyncCriterion, SyncDirection, SyncOptions, TransferDirection,
    TransferOptions, TransferProgress, TransferStatus,
};
use rscp_win_shell::PowerAction;
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

// ── Shared WinSCP Dialog Helpers ─────────────────────────────────────────

fn dialog_header(
    ui: &mut egui::Ui,
    icon: IconKind,
    title: &str,
    subtitle: Option<&str>,
    badge: Option<(&str, Color32, bool)>,
) {
    ui.horizontal_top(|ui| {
        icons::draw_icon(ui, icon, 24.0);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(title).size(13.5).strong());
                if let Some((badge_text, color, show_spinner)) = badge {
                    ui.add_space(4.0);
                    let dark = ui.visuals().dark_mode;
                    let fill = if dark {
                        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 44)
                    } else {
                        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28)
                    };
                    egui::Frame::new()
                        .fill(fill)
                        .stroke(Stroke::new(1.0, color))
                        .corner_radius(CornerRadius::same(2))
                        .inner_margin(egui::Margin::symmetric(5, 1))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if show_spinner {
                                    ui.add(egui::Spinner::new().size(11.0));
                                }
                                ui.label(RichText::new(badge_text).small().strong().color(color));
                            });
                        });
                }
            });
            if let Some(sub) = subtitle {
                ui.add(
                    egui::Label::new(
                        RichText::new(sub)
                            .small()
                            .color(ui.visuals().weak_text_color()),
                    )
                    .wrap(),
                );
            }
        });
    });
    ui.add_space(6.0);
}

fn white_box<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let border = if ui.visuals().dark_mode {
        Color32::from_rgb(69, 69, 69)
    } else {
        Color32::from_rgb(189, 189, 189)
    };
    egui::Frame::group(ui.style())
        .fill(ui.visuals().extreme_bg_color)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(egui::Margin::same(8))
        .show(ui, add_contents)
}

fn dialog_footer(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            add_buttons(ui);
        });
    });
}

fn error_banner(ui: &mut egui::Ui, message: &str) {
    let dark = ui.visuals().dark_mode;
    let fill = if dark {
        Color32::from_rgb(74, 26, 26)
    } else {
        Color32::from_rgb(253, 236, 238)
    };
    let border = Color32::from_rgb(196, 43, 28);
    let fg = if dark {
        Color32::from_rgb(255, 200, 200)
    } else {
        Color32::from_rgb(148, 22, 16)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_top(|ui| {
                icons::draw_icon(ui, IconKind::Warning, 16.0);
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(message).small().color(fg)).wrap());
            });
        });
}

fn format_mtime(st: Option<SystemTime>) -> String {
    match st {
        Some(t) => DateTime::<Local>::from(t)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string(),
        None => "—".to_string(),
    }
}

fn compare_mtimes_secs(a: Option<SystemTime>, b: Option<SystemTime>) -> Option<Ordering> {
    let secs = |st: SystemTime| st.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
    match (a.and_then(secs), b.and_then(secs)) {
        (Some(sa), Some(sb)) => Some(sa.cmp(&sb)),
        _ => None,
    }
}

fn format_duration_hms(total_secs: u64) -> String {
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

pub(crate) fn direction_meta(dir: TransferDirection, txt: &UiText) -> (IconKind, &'static str, Color32) {
    match dir {
        TransferDirection::Upload => (
            IconKind::Upload,
            txt.q_op_upload,
            Color32::from_rgb(38, 146, 58),
        ),
        TransferDirection::Download => (
            IconKind::Download,
            txt.q_op_download,
            Color32::from_rgb(0, 114, 198),
        ),
    }
}

// ── 1. Interactive Overwrite Confirmation Prompt ─────────────────────────

#[derive(Default)]
pub struct OverwritePromptState {
    pub queue: VecDeque<OverwritePromptRequest>,
}

pub fn show_overwrite_prompt_dialog(
    ctx: &egui::Context,
    state: &mut OverwritePromptState,
    txt: &UiText,
) {
    // The transfer was cancelled meanwhile: nobody waits for the answer any more.
    state.queue.retain(|request| !request.responder.is_closed());
    let Some(front) = state.queue.front() else {
        return;
    };
    let query = front.query.clone();
    let kind = front.kind;
    let pending_count = state.queue.len();

    let mut open = true;
    let mut chosen: Option<OverwriteChoice> = None;
    // Every question has to be seen, also the one that takes the place of another.
    let question = (pending_count, front.tab_id, &query.source_path, &query.dest_path);
    let keys = question_keys(ctx, "winscp_overwrite_prompt_dialog_v1", question);

    let cmp = compare_mtimes_secs(query.source_mtime, query.dest_mtime);
    let source_newer = cmp == Some(Ordering::Greater);
    let dest_newer = cmp == Some(Ordering::Less);
    let source_older = cmp == Some(Ordering::Less);
    let dest_older = cmp == Some(Ordering::Greater);

    let relocate_color = Color32::from_rgb(196, 120, 0);
    let (dir_icon, dir_label, dir_color) = match kind {
        OverwritePromptKind::Transfer => direction_meta(query.direction, txt),
        OverwritePromptKind::Relocate {
            op: RelocateOp::Rename,
            ..
        } => (IconKind::Rename, txt.act_rename, relocate_color),
        OverwritePromptKind::Relocate {
            op: RelocateOp::Duplicate,
            ..
        } => (IconKind::Duplicate, txt.act_copy, relocate_color),
        OverwritePromptKind::SaveAs => (IconKind::Save, txt.btn_save, relocate_color),
    };
    let is_transfer = kind == OverwritePromptKind::Transfer;
    // Newer, Resume and Rename need to know something about the target.
    let is_known = !query.dest_unknown;
    let offer_skip = kind != OverwritePromptKind::SaveAs;
    let offer_all =
        offer_skip && !matches!(kind, OverwritePromptKind::Relocate { many: false, .. });
    let message = if query.dest_unknown {
        txt.ow_unknown_msg
    } else if is_transfer {
        txt.ow_prompt_msg
    } else {
        txt.ow_replace_msg
    };
    let badge_text = if pending_count > 1 {
        format!("{dir_label} (1/{pending_count})")
    } else {
        dir_label.to_string()
    };

    egui::Window::new(txt.ow_title)
        .id(egui::Id::new("winscp_overwrite_prompt_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 550.0, 330.0))
        .default_width(540.0)
        .max_width(580.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(
                ui,
                IconKind::Warning,
                txt.ow_title,
                Some(message),
                Some((&badge_text, dir_color, false)),
            );

            let dark = ui.visuals().dark_mode;
            let newer_color = if dark {
                Color32::from_rgb(94, 214, 118)
            } else {
                Color32::from_rgb(24, 134, 48)
            };
            let older_color = ui.visuals().weak_text_color();
            let newer_bg = if dark {
                Color32::from_rgba_unmultiplied(46, 158, 68, 28)
            } else {
                Color32::from_rgba_unmultiplied(46, 158, 68, 18)
            };

            white_box(ui, |ui| {
                ui.set_min_width(500.0);
                ui.spacing_mut().item_spacing.y = 6.0;

                // Source row
                render_overwrite_entry_row(
                    ui,
                    dir_icon,
                    txt.ow_source,
                    &query.source_path,
                    Some((query.source_size, query.source_mtime)),
                    source_newer,
                    source_older,
                    newer_color,
                    older_color,
                    newer_bg,
                    txt,
                );

                ui.separator();

                // Destination row
                render_overwrite_entry_row(
                    ui,
                    IconKind::FileGeneric,
                    txt.ow_dest,
                    &query.dest_path,
                    is_known.then_some((query.dest_size, query.dest_mtime)),
                    dest_newer,
                    dest_older,
                    newer_color,
                    older_color,
                    newer_bg,
                    txt,
                );
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            // Row 1: Primary overwrite / skip actions
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Check),
                    txt.ow_btn_overwrite,
                    DialogBtnStyle::Primary,
                    true,
                )
                .clicked()
                    || keys.enter
                {
                    chosen = Some(OverwriteChoice::Overwrite);
                }
                if offer_all
                    && icons::dialog_button(
                        ui,
                        None,
                        txt.ow_btn_overwrite_all,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                {
                    chosen = Some(OverwriteChoice::OverwriteAll);
                }
                if offer_skip
                    && icons::dialog_button(
                        ui,
                        None,
                        txt.ow_btn_skip,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                {
                    chosen = Some(OverwriteChoice::Skip);
                }
                if offer_all
                    && icons::dialog_button(
                        ui,
                        None,
                        txt.ow_btn_skip_all,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                {
                    chosen = Some(OverwriteChoice::SkipAll);
                }
            });

            ui.add_space(4.0);

            // Row 2: Conditional overwrite / resume / rename / cancel
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                if is_transfer
                    && is_known
                    && icons::dialog_button(
                        ui,
                        None,
                        txt.ow_btn_newer,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                {
                    chosen = Some(OverwriteChoice::NewerOnly);
                }
                if is_transfer
                    && is_known
                    && icons::dialog_button(
                        ui,
                        Some(IconKind::Play),
                        txt.ow_btn_resume,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                {
                    chosen = Some(OverwriteChoice::Resume);
                }
                if is_transfer
                    && is_known
                    && icons::dialog_button(
                        ui,
                        Some(IconKind::Rename),
                        txt.ow_btn_rename,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                {
                    chosen = Some(OverwriteChoice::Rename);
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Stop),
                    txt.ow_btn_cancel,
                    DialogBtnStyle::Danger,
                    true,
                )
                .clicked()
                {
                    chosen = Some(OverwriteChoice::Cancel);
                }
            });
        });

    if chosen.is_none() && (!open || keys.escape) {
        chosen = Some(OverwriteChoice::Cancel);
    }

    if let Some(choice) = chosen {
        if let Some(req) = state.queue.pop_front() {
            let _ = req.responder.send(choice);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_overwrite_entry_row(
    ui: &mut egui::Ui,
    icon: IconKind,
    role_label: &str,
    path: &str,
    // Size and time, `None` when the server does not tell them.
    details: Option<(u64, Option<SystemTime>)>,
    is_newer: bool,
    is_older: bool,
    newer_color: Color32,
    older_color: Color32,
    newer_bg: Color32,
    txt: &UiText,
) {
    let frame = if is_newer {
        egui::Frame::new()
            .fill(newer_bg)
            .corner_radius(CornerRadius::same(2))
            .inner_margin(egui::Margin::symmetric(6, 4))
    } else {
        egui::Frame::new().inner_margin(egui::Margin::symmetric(6, 4))
    };

    frame.show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.horizontal_top(|ui| {
                icons::draw_icon(ui, icon, 14.0);
                ui.label(RichText::new(role_label).strong());
                ui.add(egui::Label::new(RichText::new(&*shown_name(path)).monospace()).wrap());
            });

            let Some((size, mtime)) = details else {
                return;
            };
            ui.horizontal_wrapped(|ui| {
                ui.add_space(18.0);
                ui.label(
                    RichText::new(txt.props_size_label)
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
                ui.label(RichText::new(format_size(size)).small().strong());

                ui.label(RichText::new("•").small().color(ui.visuals().weak_text_color()));

                ui.label(
                    RichText::new(txt.prop_mtime)
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
                let ts_str = format_mtime(mtime);
                if is_newer {
                    ui.label(
                        RichText::new(format!("{ts_str} ▲"))
                            .small()
                            .strong()
                            .color(newer_color),
                    );
                } else if is_older {
                    ui.label(
                        RichText::new(format!("{ts_str} ▼"))
                            .small()
                            .color(older_color),
                    );
                } else {
                    ui.label(RichText::new(ts_str).small());
                }
            });
        });
    });
}

// ── 2. Foreground Transfer Progress Modal ────────────────────────────────

#[derive(Default)]
pub struct ForegroundProgressState {
    pub open: bool,
    pub tab_id: Option<Uuid>,
    pub item_id: Option<Uuid>,
    pub progress: Option<TransferProgress>,
    pub speed_limit_kb: u64,
    pub once_finished: QueueOnceEmptyAction,
    pub started_at: Option<Instant>,
    /// Which of the items of the same action is running, from 1, and how many there are.
    pub position: usize,
    pub count: usize,
    /// Transferred for all these items so far.
    pub run_bytes: u64,
    pub error: Option<String>,
    pub finished: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForegroundProgressAction {
    None,
    Cancel(Uuid),
    SetSpeed(Uuid, Option<u64>),
    ProceedInBackground,
}

const SPEED_LIMIT_PRESETS_KB: [u64; 6] = [0, 1024, 512, 256, 128, 64];

fn speed_limit_label(kb: u64, txt: &UiText) -> String {
    if kb == 0 {
        format!("∞ ({})", txt.xfer_resume_off)
    } else {
        format!("{kb} KB/s")
    }
}

/// Label of [`once_empty_combo`].
fn once_empty_label(
    stored: QueueOnceEmptyAction,
    power: Option<PowerAction>,
    txt: &UiText,
) -> &'static str {
    match (power, stored) {
        (Some(PowerAction::Suspend), _) => txt.po_sleep,
        (Some(PowerAction::ShutDown), _) => txt.po_shut_down,
        (None, QueueOnceEmptyAction::StayIdle) => txt.fg_stay_idle,
        (None, QueueOnceEmptyAction::Disconnect) => txt.fg_disconnect,
    }
}

/// What is done when transfers have ended. `power` is for the whole computer and only once, so it is
/// not a part of the setting.
pub(crate) fn once_empty_combo(
    ui: &mut egui::Ui,
    id: &str,
    width: f32,
    is_small: bool,
    stored: &mut QueueOnceEmptyAction,
    power: &mut Option<PowerAction>,
    txt: &UiText,
) {
    let mut shown = RichText::new(once_empty_label(*stored, *power, txt));
    if is_small {
        shown = shown.small();
    }
    egui::ComboBox::from_id_salt(id).width(width).selected_text(shown).show_ui(ui, |ui| {
        for action in [QueueOnceEmptyAction::StayIdle, QueueOnceEmptyAction::Disconnect] {
            let is_chosen = power.is_none() && *stored == action;
            if ui.selectable_label(is_chosen, once_empty_label(action, None, txt)).clicked() {
                (*stored, *power) = (action, None);
            }
        }
        for action in [PowerAction::Suspend, PowerAction::ShutDown] {
            let label = once_empty_label(*stored, Some(action), txt);
            let entry = ui.selectable_label(*power == Some(action), label);
            if entry.on_hover_text(txt.po_once_hint).clicked() {
                *power = Some(action);
            }
        }
    });
}

pub fn show_foreground_progress_dialog(
    ctx: &egui::Context,
    state: &mut ForegroundProgressState,
    power: &mut Option<PowerAction>,
    txt: &UiText,
) -> ForegroundProgressAction {
    if !state.open {
        return ForegroundProgressAction::None;
    }

    if !state.finished {
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    let mut open = state.open;
    let mut action = ForegroundProgressAction::None;
    // Only when it is finished: before, a key must not cancel the transfer.
    let keys = dialog_keys(ctx, "winscp_foreground_progress_dialog_v1");
    let mut close_now = state.finished && (keys.enter || keys.escape);

    let effective_item_id = state
        .item_id
        .or_else(|| state.progress.as_ref().map(|p| p.item_id));
    let progress_snap = state.progress.clone();
    let reconnecting = progress_snap
        .as_ref()
        .and_then(|p| p.reconnecting.clone())
        .filter(|_| !state.finished);
    let error_msg = state
        .error
        .clone()
        .or_else(|| progress_snap.as_ref().and_then(|p| p.error.clone()));

    let (dir_icon, dir_label, dir_color) = match progress_snap.as_ref().map(|p| p.direction) {
        Some(dir) => direction_meta(dir, txt),
        None => (IconKind::Sync, txt.fg_title, Color32::from_rgb(0, 114, 198)),
    };

    let status_badge: Option<(&str, Color32, bool)> = match progress_snap.as_ref().map(|p| p.status)
    {
        Some(TransferStatus::Completed) => {
            Some((txt.q_status_done, Color32::from_rgb(38, 146, 58), false))
        }
        Some(TransferStatus::Failed) => {
            Some((txt.q_status_error, Color32::from_rgb(202, 46, 42), false))
        }
        Some(TransferStatus::Cancelled) => {
            Some((txt.q_status_stopped, Color32::from_rgb(176, 118, 0), false))
        }
        Some(TransferStatus::Paused) => {
            Some((txt.q_status_paused, Color32::from_rgb(176, 118, 0), false))
        }
        Some(TransferStatus::Pending) => Some((txt.q_status_queued, dir_color, true)),
        Some(TransferStatus::Running) if reconnecting.is_some() => {
            Some((txt.q_status_reconnecting, Color32::from_rgb(196, 120, 0), true))
        }
        Some(TransferStatus::Running) => Some((dir_label, dir_color, !state.finished)),
        None => {
            if state.finished {
                if error_msg.is_some() {
                    Some((txt.q_status_error, Color32::from_rgb(202, 46, 42), false))
                } else {
                    Some((txt.q_status_done, Color32::from_rgb(38, 146, 58), false))
                }
            } else {
                Some((txt.loading_text, dir_color, true))
            }
        }
    };

    egui::Window::new(txt.fg_title)
        .id(egui::Id::new("winscp_foreground_progress_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 520.0, 325.0))
        .default_width(520.0)
        .min_width(500.0)
        .max_width(540.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            dialog_header(ui, dir_icon, txt.fg_title, None, status_badge);

            let (source, dest, bytes_done, total_bytes, speed_bps, eta_secs, is_paused) =
                match &progress_snap {
                    Some(p) => (
                        shown_name(&p.source),
                        shown_name(&p.destination),
                        p.bytes_transferred,
                        p.total_bytes,
                        p.speed_bps,
                        p.eta_secs,
                        p.status == TransferStatus::Paused,
                    ),
                    None => ("—".into(), "—".into(), 0, 0, 0, None, false),
                };

            // Source -> Destination box
            white_box(ui, |ui| {
                ui.set_min_width(478.0);
                egui::Grid::new("fg_transfer_paths_grid")
                    .num_columns(2)
                    .spacing([8.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new(txt.ow_source).strong());
                        ui.add(egui::Label::new(RichText::new(&*source).monospace()).wrap());
                        ui.end_row();

                        ui.label(RichText::new(txt.ow_dest).strong());
                        ui.add(egui::Label::new(RichText::new(&*dest).monospace()).wrap());
                        ui.end_row();
                    });
            });

            ui.add_space(6.0);

            // Live ProgressBar
            let fraction = if total_bytes > 0 {
                (bytes_done as f32 / total_bytes as f32).clamp(0.0, 1.0)
            } else if state.finished && error_msg.is_none() {
                1.0
            } else {
                0.0
            };
            let bar_text = if total_bytes > 0 {
                format!(
                    "{:.1}% ({} / {})",
                    fraction * 100.0,
                    format_size(bytes_done),
                    format_size(total_bytes)
                )
            } else {
                format!("{:.1}%", fraction * 100.0)
            };
            ui.add(
                egui::ProgressBar::new(fraction)
                    .desired_width(ui.available_width())
                    .text(bar_text)
                    .animate(!state.finished && !is_paused),
            );

            ui.add_space(6.0);

            // Metrics Grid: Transferred, Speed, Elapsed, ETA
            let elapsed_str = state
                .started_at
                .map(|t| format_duration_hms(t.elapsed().as_secs()))
                .unwrap_or_else(|| "00:00:00".to_string());
            let eta_str = eta_secs
                .map(format_duration_hms)
                .unwrap_or_else(|| "—".to_string());
            let speed_str = if speed_bps > 0 {
                format!("{}/s", format_size(speed_bps))
            } else {
                "—".to_string()
            };
            let transferred_str = if total_bytes > 0 {
                format!("{} / {}", format_size(bytes_done), format_size(total_bytes))
            } else {
                format_size(bytes_done)
            };

            white_box(ui, |ui| {
                ui.set_min_width(478.0);
                egui::Grid::new("fg_transfer_metrics_grid")
                    .num_columns(4)
                    .spacing([12.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("{}:", txt.q_transferred))
                                .color(ui.visuals().weak_text_color()),
                        );
                        ui.label(RichText::new(transferred_str).strong());

                        ui.label(
                            RichText::new(format!("{}:", txt.q_speed))
                                .color(ui.visuals().weak_text_color()),
                        );
                        ui.label(RichText::new(speed_str).strong());
                        ui.end_row();

                        ui.label(
                            RichText::new(txt.fg_elapsed).color(ui.visuals().weak_text_color()),
                        );
                        ui.monospace(elapsed_str);

                        ui.label(RichText::new(txt.fg_eta).color(ui.visuals().weak_text_color()));
                        ui.monospace(eta_str);
                        ui.end_row();

                        if state.count > 1 {
                            ui.label(
                                RichText::new(format!("{}:", txt.fg_position))
                                    .color(ui.visuals().weak_text_color()),
                            );
                            let position = format!("{}/{}", state.position, state.count);
                            ui.label(RichText::new(position).strong());

                            ui.label(
                                RichText::new(format!("{}:", txt.fg_run_total))
                                    .color(ui.visuals().weak_text_color()),
                            );
                            ui.label(RichText::new(format_size(state.run_bytes)).strong());
                            ui.end_row();
                        }
                    });
            });

            ui.add_space(6.0);

            // Controls: Speed limit + Once finished
            egui::Grid::new("fg_transfer_controls_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label(txt.fg_speed_limit);
                    ui.add_enabled_ui(!state.finished, |ui| {
                        let prev_speed = state.speed_limit_kb;
                        egui::ComboBox::from_id_salt("fg_speed_limit_combo")
                            .width(190.0)
                            .selected_text(speed_limit_label(state.speed_limit_kb, txt))
                            .show_ui(ui, |ui| {
                                for preset in SPEED_LIMIT_PRESETS_KB {
                                    ui.selectable_value(
                                        &mut state.speed_limit_kb,
                                        preset,
                                        speed_limit_label(preset, txt),
                                    );
                                }
                            });
                        if state.speed_limit_kb != prev_speed {
                            if let Some(id) = effective_item_id {
                                let bps = (state.speed_limit_kb > 0)
                                    .then_some(state.speed_limit_kb * 1024);
                                action = ForegroundProgressAction::SetSpeed(id, bps);
                            }
                        }
                    });
                    ui.end_row();

                    ui.label(txt.fg_once_finished);
                    let id = "fg_once_finished_combo";
                    once_empty_combo(ui, id, 190.0, false, &mut state.once_finished, power, txt);
                    ui.end_row();
                });

            if let Some(reason) = &reconnecting {
                ui.add_space(6.0);
                error_banner(ui, &format!("{} {}", txt.fg_reconnecting, shown_text(reason)));
            } else if let Some(err) = &error_msg {
                ui.add_space(6.0);
                error_banner(ui, &shown_text(err));
            }

            dialog_footer(ui, |ui| {
                if state.finished {
                    if icons::dialog_button(
                        ui,
                        None,
                        txt.btn_close,
                        DialogBtnStyle::Primary,
                        true,
                    )
                    .clicked()
                    {
                        close_now = true;
                    }
                } else {
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Stop),
                        txt.btn_cancel,
                        DialogBtnStyle::Danger,
                        effective_item_id.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(id) = effective_item_id {
                            action = ForegroundProgressAction::Cancel(id);
                        }
                    }
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::ArrowDown),
                        txt.fg_proceed_bg,
                        DialogBtnStyle::Standard,
                        true,
                    )
                    .clicked()
                    {
                        close_now = true;
                        action = ForegroundProgressAction::ProceedInBackground;
                    }
                }
            });
        });

    if !open && !close_now {
        if state.finished {
            close_now = true;
        } else {
            close_now = true;
            action = ForegroundProgressAction::ProceedInBackground;
        }
    }

    state.open = !close_now;
    action
}

// ── 3. Keep Remote Directory Up to Date Configuration Dialog ─────────────

pub struct KeepUpToDateDialogState {
    pub open: bool,
    pub owner_tab_id: Option<Uuid>,
    pub local_dir: String,
    pub remote_dir: String,
    pub delete_files: bool,
    pub recursive: bool,
    pub existing_only: bool,
    pub sync_on_start: bool,
    /// Seconds, as in the dialog of the synchronization.
    pub time_offset_input: String,
    pub active: bool,
    pub logs: Vec<String>,
}

impl Default for KeepUpToDateDialogState {
    fn default() -> Self {
        Self {
            open: false,
            owner_tab_id: None,
            local_dir: String::new(),
            remote_dir: String::new(),
            delete_files: false,
            recursive: true,
            existing_only: false,
            sync_on_start: false,
            time_offset_input: "0".into(),
            active: false,
            logs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum KeepUpToDateDialogAction {
    None,
    Start {
        tab_id: Uuid,
        local_root: PathBuf,
        remote_root: String,
        options: SyncOptions,
    },
    Stop {
        tab_id: Uuid,
    },
    Minimize,
}

pub fn show_keep_up_to_date_dialog(
    ctx: &egui::Context,
    state: &mut KeepUpToDateDialogState,
    tab_id: Uuid,
    transfer_options: &TransferOptions,
    txt: &UiText,
) -> KeepUpToDateDialogAction {
    if !state.open {
        return KeepUpToDateDialogAction::None;
    }

    let mut open = state.open;
    let mut close_requested = false;
    let keys = dialog_keys(ctx, "winscp_keep_up_to_date_dialog_v1");
    let mut action = KeepUpToDateDialogAction::None;
    let effective_tab = state.owner_tab_id.unwrap_or(tab_id);

    let status_badge = if state.active {
        Some((txt.badge_on, Color32::from_rgb(38, 146, 58), true))
    } else {
        None
    };

    egui::Window::new(txt.kutd_title)
        .id(egui::Id::new("winscp_keep_up_to_date_dialog_v1"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 560.0, 440.0))
        .default_size([560.0, 440.0])
        .min_size([500.0, 380.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            dialog_header(
                ui,
                IconKind::KeepUpToDate,
                txt.kutd_title,
                Some(txt.kutd_subtitle),
                status_badge,
            );

            // Directories box (disabled while active)
            white_box(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add_enabled_ui(!state.active, |ui| {
                    egui::Grid::new("kutd_directories_grid")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label(txt.adv_local_dir);
                            ui.horizontal(|ui| {
                                let input_w = (ui.available_width() - 96.0).max(160.0);
                                ui.add(
                                    TextEdit::singleline(&mut state.local_dir)
                                        .desired_width(input_w),
                                );
                                if icons::dialog_button(
                                    ui,
                                    Some(IconKind::FolderOpen),
                                    txt.btn_browse,
                                    DialogBtnStyle::Standard,
                                    !state.active,
                                )
                                .clicked()
                                {
                                    let mut picker = rfd::FileDialog::new();
                                    let cur = state.local_dir.trim();
                                    if !cur.is_empty() && Path::new(cur).is_dir() {
                                        picker = picker.set_directory(cur);
                                    }
                                    if let Some(p) = picker.pick_folder() {
                                        state.local_dir = p.to_string_lossy().into_owned();
                                    }
                                }
                            });
                            ui.end_row();

                            ui.label(txt.adv_remote_dir);
                            ui.add(
                                TextEdit::singleline(&mut state.remote_dir)
                                    .desired_width(ui.available_width().max(180.0)),
                            );
                            ui.end_row();
                        });
                });
            });

            ui.add_space(6.0);

            // Options checkboxes (disabled while active)
            white_box(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add_enabled_ui(!state.active, |ui| {
                    egui::Grid::new("kutd_options_grid")
                        .num_columns(2)
                        .spacing([18.0, 5.0])
                        .show(ui, |ui| {
                            ui.checkbox(&mut state.delete_files, txt.kutd_delete_files);
                            ui.checkbox(&mut state.recursive, txt.kutd_recursive);
                            ui.end_row();

                            ui.checkbox(&mut state.existing_only, txt.kutd_existing_only);
                            ui.checkbox(&mut state.sync_on_start, txt.kutd_sync_on_start);
                            ui.end_row();

                            ui.label(txt.sync_time_offset);
                            ui.add(
                                TextEdit::singleline(&mut state.time_offset_input)
                                    .desired_width(60.0),
                            );
                            ui.end_row();
                        });
                });
            });

            ui.add_space(6.0);

            // Live activity log header + scrollable monospace console
            ui.horizontal(|ui| {
                ui.label(RichText::new(txt.kutd_live_log).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !state.logs.is_empty()
                        && icons::icon_button(ui, IconKind::Delete, txt.log_clear, txt.log_clear)
                            .clicked()
                    {
                        state.logs.clear();
                    }
                });
            });
            ui.add_space(2.0);

            let log_height = (ui.available_height() - 48.0).max(96.0);
            white_box(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ScrollArea::vertical()
                    .id_salt("kutd_live_log_scroll")
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .max_height(log_height)
                    .min_scrolled_height(log_height)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        if state.logs.is_empty() {
                            ui.label(
                                RichText::new(txt.status_idle)
                                    .small()
                                    .italics()
                                    .color(ui.visuals().weak_text_color()),
                            );
                        } else {
                            for line in &state.logs {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&*shown_text(line)).monospace().small(),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                    });
            });

            let can_start =
                !state.local_dir.trim().is_empty() && !state.remote_dir.trim().is_empty();

            dialog_footer(ui, |ui| {
                if icons::dialog_button(ui, None, txt.btn_close, DialogBtnStyle::Standard, true)
                    .clicked()
                {
                    close_requested = true;
                }

                if icons::dialog_button(
                    ui,
                    Some(IconKind::ArrowDown),
                    txt.kutd_minimize,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    close_requested = true;
                    action = KeepUpToDateDialogAction::Minimize;
                }

                if state.active {
                    if icons::dialog_button(
                        ui,
                        Some(IconKind::Stop),
                        txt.kutd_stop,
                        DialogBtnStyle::Danger,
                        true,
                    )
                    .clicked()
                    {
                        action = KeepUpToDateDialogAction::Stop {
                            tab_id: effective_tab,
                        };
                    }
                } else if icons::dialog_button(
                    ui,
                    Some(IconKind::Play),
                    txt.kutd_start,
                    DialogBtnStyle::Primary,
                    can_start,
                )
                .clicked()
                    || (can_start && keys.confirms(ctx))
                {
                    state.owner_tab_id = Some(effective_tab);
                    let options = SyncOptions {
                        direction: SyncDirection::Remote,
                        criterion: SyncCriterion::Time,
                        delete_extraneous: state.delete_files,
                        mirror: false,
                        mask: transfer_options.mask.clone(),
                        transfer_options: transfer_options.clone(),
                        time_offset_secs: state.time_offset_input.trim().parse().unwrap_or(0),
                        recursive: state.recursive,
                        existing_only: state.existing_only,
                        sync_on_start: state.sync_on_start,
                        timestamps_only: false,
                        newer_only: false,
                        remote_bin: None,
                    };
                    action = KeepUpToDateDialogAction::Start {
                        tab_id: effective_tab,
                        local_root: PathBuf::from(state.local_dir.trim()),
                        remote_root: state.remote_dir.trim().to_string(),
                        options,
                    };
                }
            });
        });

    if keys.escape && state.active {
        // As in the original: closing would leave it running unseen.
        action = KeepUpToDateDialogAction::Stop {
            tab_id: effective_tab,
        };
    } else {
        close_requested |= keys.escape;
    }
    state.open = open && !close_requested;
    action
}
