// Javid -- native desktop control panel for javid-client / javid-server.
// Pure Rust, no webview: eframe (egui) only. See README.md for the honesty notes on
// which panels are fully wired to javid-client and which are not-yet-implemented stubs.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app;
mod model;
mod rtl;
mod theme;

fn main() -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([980.0, 640.0])
        .with_min_inner_size([760.0, 480.0])
        .with_title("Javid");
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Javid",
        native_options,
        Box::new(|cc| {
            theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(app::JavidApp::new()))
        }),
    )
}
