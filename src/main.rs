#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod tunnel;



fn main() -> Result<(), eframe::Error> {

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([860.0, 620.0])
            .with_min_inner_size([760.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "SSH Tunnel Proxy",
        options,
        Box::new(|_cc| Ok(Box::new(app::TunnelApp::default()))),
    )
}
