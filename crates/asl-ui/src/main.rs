mod app;
mod paint;

use std::sync::Arc;

use app::AslDesktopApp;
use asl_runtime::{default_data_dir, AslEngine};
use eframe::egui;

fn main() -> eframe::Result<()> {
    let engine = AslEngine::open(default_data_dir()).expect("failed to open ASL workspace");
    let _ = engine.ensure_default_setup();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ASL — Android Subsystem for Linux (0% Emulation)")
            .with_inner_size([1420.0, 880.0])
            .with_min_inner_size([1100.0, 720.0])
            .with_icon(Arc::new(paint::generate_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "ASL — Android Subsystem for Linux",
        options,
        Box::new(move |cc| {
            app::configure_theme(&cc.egui_ctx);
            Ok(Box::new(AslDesktopApp::new(engine)))
        }),
    )
}
