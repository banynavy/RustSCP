//! Message at the end of transfers of which something was not transferred.

use crate::dialog_keys::message_keys;
use crate::dialogs::{centered_window_pos, dialog_footer, dialog_header, white_box};
use crate::i18n::UiText;
use crate::icons::{self, DialogBtnStyle, IconKind};
use crate::messages::TransferTally;
use egui::{RichText, ScrollArea};

pub struct ReportView<'a> {
    pub tally: &'a TransferTally,
    /// Why the rest was not tried.
    pub stopped: Option<&'a str>,
    /// What else there is to say about it.
    pub notes: &'a [String],
    /// Trying again does also what is not in the list.
    pub runs_rest: bool,
    /// How many of the reports wait behind this one.
    pub waiting: usize,
    /// Trying again is offered only when it can work.
    pub can_retry: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportAction {
    None,
    Close,
    Retry,
}

/// What was done, in one line.
pub fn tally_text(tally: &TransferTally, txt: &UiText) -> String {
    let at_least = if tally.at_least {
        format!("{} ", txt.rp_at_least)
    } else {
        String::new()
    };
    let mut text = format!("{} {at_least}{}.", txt.rp_files, tally.files);
    if tally.folders > 0 {
        text += &format!(" {} {}.", txt.rp_folders, tally.folders);
    }
    if !tally.failed.is_empty() {
        text += &format!(" {} {}.", txt.rp_failed, tally.failed.len());
    }
    text
}

/// The message as text for the clipboard, one item on a line.
pub fn copied_text(view: &ReportView, txt: &UiText) -> String {
    let mut lines = vec![tally_text(view.tally, txt)];
    lines.extend(view.stopped.map(|reason| format!("{} {reason}", txt.rp_stopped)));
    lines.extend(view.notes.iter().cloned());
    let items = view.tally.failed.iter();
    lines.extend(items.map(|(path, reason)| format!("{path}\t{}", one_line(reason))));
    lines.join("\r\n")
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn show_transfer_report(ctx: &egui::Context, view: &ReportView, txt: &UiText) -> ReportAction {
    let mut action = ReportAction::None;
    let mut open = true;
    let keys = message_keys(ctx, "winscp_transfer_report", view.waiting);
    let title = if view.waiting > 0 {
        format!("{} (1/{})", txt.rp_title, view.waiting + 1)
    } else {
        txt.rp_title.to_string()
    };
    egui::Window::new(title)
        .id(egui::Id::new("winscp_transfer_report"))
        .open(&mut open)
        .default_pos(centered_window_pos(ctx, 640.0, 380.0))
        .default_width(640.0)
        .max_width(680.0)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            let summary = tally_text(view.tally, txt);
            dialog_header(ui, IconKind::Warning, txt.rp_title, Some(&summary));
            if let Some(reason) = view.stopped {
                let text = format!("{} {}", txt.rp_stopped, one_line(reason));
                ui.add(egui::Label::new(RichText::new(text).strong()).wrap());
                ui.add_space(4.0);
            }
            for note in view.notes {
                ui.add(egui::Label::new(note).wrap());
                ui.add_space(4.0);
            }
            white_box(ui, |ui| {
                ui.set_min_width(600.0);
                let line = ui.text_style_height(&egui::TextStyle::Monospace)
                    + ui.text_style_height(&egui::TextStyle::Small)
                    + ui.spacing().item_spacing.y;
                // Only the visible rows are laid out, there can be thousands of them.
                ScrollArea::both()
                    .id_salt("transfer_report_scroll")
                    .max_height(260.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, line + 4.0, view.tally.failed.len(), |ui, rows| {
                        for (path, reason) in &view.tally.failed[rows] {
                            ui.vertical(|ui| {
                                ui.set_min_height(line + 4.0);
                                let path = RichText::new(path).monospace();
                                ui.add(egui::Label::new(path).extend());
                                let reason = RichText::new(one_line(reason)).small();
                                ui.add(egui::Label::new(reason).extend());
                            });
                        }
                    });
            });
            if !view.can_retry {
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(txt.rp_no_retry).small().weak()).wrap());
            }
            dialog_footer(ui, |ui| {
                let close = if view.can_retry {
                    DialogBtnStyle::Standard
                } else {
                    DialogBtnStyle::Primary
                };
                if icons::dialog_button(ui, None, txt.btn_close, close, true).clicked() {
                    action = ReportAction::Close;
                }
                if view.can_retry
                    && icons::dialog_button(
                        ui,
                        Some(IconKind::Retry),
                        if view.runs_rest { txt.rp_run_rest } else { txt.rp_retry },
                        DialogBtnStyle::Primary,
                        true,
                    )
                    .clicked()
                {
                    action = ReportAction::Retry;
                }
                if icons::dialog_button(
                    ui,
                    Some(IconKind::Clipboard),
                    txt.rp_copy,
                    DialogBtnStyle::Standard,
                    true,
                )
                .clicked()
                {
                    ctx.copy_text(copied_text(view, txt));
                }
            });
        });
    if action == ReportAction::None {
        if keys.enter && view.can_retry {
            action = ReportAction::Retry;
        } else if !open || keys.escape || keys.enter {
            action = ReportAction::Close;
        }
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    #[test]
    fn report_tells_how_much_was_done_and_what_was_not() {
        let txt = UiText::for_lang(Lang::En);
        let mut tally = TransferTally {
            files: 7,
            ..Default::default()
        };
        tally.add(TransferTally {
            files: 2,
            folders: 1,
            at_least: true,
            failed: vec![("/a".into(), "Permission denied:\r\n  /a".into())],
        });
        let text = tally_text(&tally, txt);
        for part in [
            format!("{} {} 9.", txt.rp_files, txt.rp_at_least),
            format!("{} 1.", txt.rp_folders),
            format!("{} 1.", txt.rp_failed),
        ] {
            assert!(text.contains(&part), "{text}");
        }
        let view = ReportView {
            tally: &tally,
            stopped: Some("disk full"),
            notes: &["a note".to_string()],
            runs_rest: false,
            waiting: 0,
            can_retry: true,
        };
        let copied = copied_text(&view, txt);
        let lines: Vec<&str> = copied.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[1].contains("disk full"));
        assert_eq!(lines[2], "a note");
        assert_eq!(lines[3], "/a\tPermission denied: /a");
    }
}
