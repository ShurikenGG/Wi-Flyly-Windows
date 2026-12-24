use super::WiFlylyUiApp;
use crate::ipc::{send_ipc_request, CoreStateSnapshot, IpcRequest};
use eframe::egui;

pub fn render(app: &mut WiFlylyUiApp, ui: &mut egui::Ui, snap: &CoreStateSnapshot) {
    ui.heading("Active Transfers");
    if snap.transfers.is_empty() {
        ui.label("No active transfers.");
        return;
    }

    for t in &snap.transfers {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.strong(format!(
                    "{} ({}) — {}",
                    t.current_file, t.direction, t.peer_name
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(&t.state);
                });
            });

            let frac = if t.total_bytes > 0 {
                (t.transferred_bytes as f32 / t.total_bytes as f32).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let mb_done = t.transferred_bytes as f64 / 1_048_576.0;
            let mb_total = t.total_bytes as f64 / 1_048_576.0;
            let speed_mb = t.speed_bps as f64 / 1_048_576.0;

            ui.add(
                egui::ProgressBar::new(frac).text(format!(
                    "{:.1} / {:.1} MB  •  {:.1} MB/s  •  ETA {}s",
                    mb_done, mb_total, speed_mb, t.eta_seconds
                )),
            );

            ui.horizontal(|ui| {
                if t.direction == "incoming" && t.state == "pending" {
                    if ui.button("Accept").clicked() {
                        let _ = send_ipc_request(&IpcRequest::TransferAction {
                            transfer_id: t.transfer_id.clone(),
                            action: "accept".into(),
                        });
                        app.refresh_snapshot();
                    }
                    if ui.button("Decline").clicked() {
                        let _ = send_ipc_request(&IpcRequest::TransferAction {
                            transfer_id: t.transfer_id.clone(),
                            action: "reject".into(),
                        });
                        app.refresh_snapshot();
                    }
                } else if t.direction == "incoming" && t.state == "accepted" {
                    if ui.button("Pause").clicked() {
                        let _ = send_ipc_request(&IpcRequest::TransferAction {
                            transfer_id: t.transfer_id.clone(),
                            action: "pause".into(),
                        });
                    }
                } else if t.direction == "incoming" && t.state == "paused" {
                    if ui.button("Resume").clicked() {
                        let _ = send_ipc_request(&IpcRequest::TransferAction {
                            transfer_id: t.transfer_id.clone(),
                            action: "resume".into(),
                        });
                    }
                }

                if ui.button("Cancel").clicked() {
                    let _ = send_ipc_request(&IpcRequest::TransferAction {
                        transfer_id: t.transfer_id.clone(),
                        action: "cancel".into(),
                    });
                    app.refresh_snapshot();
                }
            });
        });
        ui.add_space(6.0);
    }
}
