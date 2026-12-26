#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use rscp_gui::app::RustScpApp;
use rscp_gui::theme;
use std::path::PathBuf;

fn main() -> eframe::Result<()> {
    let mut audit_dir: Option<PathBuf> = None;
    let mut auto_site: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("rscp-gui {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--audit-screenshots" => {
                if let Some(dir) = args.next() {
                    audit_dir = Some(PathBuf::from(dir));
                }
            }
            "--site" => {
                if let Some(name) = args.next() {
                    if !name.trim().is_empty() {
                        auto_site = Some(name);
                    }
                }
            }
            _ if arg.starts_with("--audit-screenshots=") => {
                let dir = arg.trim_start_matches("--audit-screenshots=");
                if !dir.is_empty() {
                    audit_dir = Some(PathBuf::from(dir));
                }
            }
            _ if arg.starts_with("--site=") => {
                let name = arg.trim_start_matches("--site=");
                if !name.trim().is_empty() {
                    auto_site = Some(name.to_string());
                }
            }
            _ => {}
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RustSCP — WinSCP-Compatible File Manager")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([900.0, 580.0]);

    if let Some(icon) = theme::load_app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    // Window layout belongs to the same portable directory as the sites.
    if let Some(dir) = std::env::var_os("RUSTSCP_CONFIG_DIR").filter(|d| !d.is_empty()) {
        options.persistence_path = Some(PathBuf::from(dir).join("window.ron"));
    }
    if audit_dir.is_some() {
        options.persist_window = false;
        options.persistence_path = Some(
            std::env::temp_dir().join(format!("rustscp_audit_persist_{}", std::process::id())),
        );
    }

    eframe::run_native(
        "RustSCP",
        options,
        Box::new(move |cc| Ok(Box::new(RustScpApp::new(cc, audit_dir, auto_site)))),
    )
}
