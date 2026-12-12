mod app;
mod paint;

use std::sync::Arc;

use app::AslDesktopApp;
use asl_runtime::{default_data_dir, AslEngine};
use eframe::egui;

fn open_workspace_with_fallback() -> Result<(AslEngine, Option<String>), Box<dyn std::error::Error + Send + Sync>> {
    let primary_dir = default_data_dir();
    match AslEngine::open(&primary_dir) {
        Ok(engine) => Ok((engine, None)),
        Err(primary_err) => {
            let fallback_dir = std::env::temp_dir().join("asl-fallback");
            let engine = AslEngine::open(&fallback_dir).map_err(|fallback_err| {
                format!(
                    "Failed to open primary workspace '{}' ({primary_err}) and fallback '{}' ({fallback_err})",
                    primary_dir.display(),
                    fallback_dir.display()
                )
            })?;
            Ok((
                engine,
                Some(format!(
                    "Primary workspace unavailable ({primary_err}); using temporary workspace '{}'",
                    fallback_dir.display()
                )),
            ))
        }
    }
}

fn main() -> eframe::Result<()> {
    let (engine, mut startup_notice) = match open_workspace_with_fallback() {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("error: {err}");
            return Err(eframe::Error::AppCreation(err));
        }
    };

    if let Err(err) = engine.reconcile_stale_instances() {
        if startup_notice.is_none() {
            startup_notice = Some(format!("Instance state recovery warning: {err}"));
        }
    }
    if let Err(err) = engine.ensure_default_setup() {
        if startup_notice.is_none() {
            startup_notice = Some(format!("Workspace initialization warning: {err}"));
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ASL — Android Subsystem for Linux (0% Emulation)")
            .with_inner_size([1420.0, 880.0])
            .with_min_inner_size([920.0, 620.0])
            .with_icon(Arc::new(paint::generate_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "ASL — Android Subsystem for Linux",
        options,
        Box::new(move |cc| {
            app::configure_theme(&cc.egui_ctx);
            let mut app = AslDesktopApp::new(engine);
            if let Some(msg) = startup_notice {
                app.set_startup_warning(msg);
            }
            Ok(Box::new(app))
        }),
    )
}
