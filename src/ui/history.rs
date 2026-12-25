use super::WiFlylyUiApp;
use crate::ipc::{send_ipc_request, CoreStateSnapshot, IpcRequest};
use eframe::egui;
use std::path::PathBuf;

pub fn render(app: &mut WiFlylyUiApp, ui: &mut egui::Ui, snap: &CoreStateSnapshot) {
    ui.horizontal(|ui| {
        ui.heading("Transfer History");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Open Downloads Folder").clicked() {
                crate::platform::tray::open_folder(&snap.config.download_dir);
            }
            if !snap.history.is_empty() && ui.button("Clear History").clicked() {
                let _ = send_ipc_request(&IpcRequest::ClearHistory);
                app.refresh_snapshot();
            }
        });
    });

    if snap.history.is_empty() {
        ui.label("No completed transfers yet.");
        return;
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        for item in &snap.history {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.strong(&item.file_name);
                        ui.small(format!(
                            "{} • {} • {:.2} MB",
                            item.direction.to_uppercase(),
                            item.peer_name,
                            item.size as f64 / 1_048_576.0
                        ));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !item.success {
                            ui.colored_label(egui::Color32::LIGHT_RED, "Failed");
                            return;
                        }
                        if ui.button("Open File").clicked() {
                            let _ = std::process::Command::new("explorer")
                                .arg(&item.saved_path)
                                .spawn();
                        }
                        if ui.button("Show in Folder").clicked() {
                            if let Some(parent) = PathBuf::from(&item.saved_path).parent() {
                                crate::platform::tray::open_folder(&parent.to_path_buf());
                            }
                        }
                    });
                });
            });
            ui.add_space(4.0);
        }
    });
}
