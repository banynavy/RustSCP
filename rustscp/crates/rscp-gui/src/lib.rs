pub mod app;
mod auth_dialog;
mod backend;
mod clipboard_files;
mod console;
mod dialog_keys;
mod dialogs;
mod drag_contents;
mod edited_files;
mod editor_window;
mod i18n;
mod icons;
mod messages;
mod prefs_dialog;
mod prefs_file;
mod progress_dialog;
mod relocate;
mod site_dialogs;
mod sync_profile_dialog;
pub mod theme;
mod transfer_report;

/// Gives tests a configuration directory of their own, with a key that is not the one of the user.
#[cfg(test)]
fn isolate_tests() {
    static ISOLATED: std::sync::Once = std::sync::Once::new();
    ISOLATED.call_once(|| {
        let dir = std::env::temp_dir().join("rustscp_gui_tests");
        std::env::set_var("RUSTSCP_CONFIG_DIR", dir);
    });
}
