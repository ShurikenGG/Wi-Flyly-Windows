use super::{UiEvent, WiFlylyUiApp};
use crate::ipc::{
    send_ipc_command, send_ipc_request, CoreStateSnapshot, IpcRequest, IpcResponse,
};
use eframe::egui;

pub fn render(app: &mut WiFlylyUiApp, ui: &mut egui::Ui, snap: &CoreStateSnapshot) {
    ui.horizontal(|ui| {
        if ui.button("Select Files to Send...").clicked() {
            if let Some(files) = rfd::FileDialog::new().pick_files() {
                let _ = send_ipc_request(&IpcRequest::StagePaths(files));
                app.refresh_snapshot();
            }
        }
        if ui.button("Select Folder...").clicked() {
            if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                let _ = send_ipc_request(&IpcRequest::StagePaths(vec![folder]));
                app.refresh_snapshot();
            }
        }
        if !snap.staged_send_paths.is_empty() && ui.button("Clear Staged").clicked() {
            let _ = send_ipc_request(&IpcRequest::ClearStagedPaths);
            app.refresh_snapshot();
        }
    });

    if !snap.staged_send_paths.is_empty() {
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.label(format!(
                "Ready to send {} item(s) — click Send on a device below:",
                snap.staged_send_paths.len()
            ));
            for p in snap.staged_send_paths.iter().take(5) {
                ui.small(p.to_string_lossy().as_ref());
            }
        });
    } else {
        ui.small("Tip: Drag and drop files or folders anywhere onto this window.");
    }

    ui.add_space(10.0);
    ui.heading("Nearby Devices");

    if snap.peers.is_empty() {
        ui.label("Scanning Wi-Fi for Wi-Flyly devices...");
    } else {
        for peer in &snap.peers {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.strong(&peer.name);
                        ui.small(format!(
                            "{} • {} • {}",
                            peer.os,
                            peer.addr,
                            if peer.trusted { "Trusted" } else { "Unpaired" }
                        ));
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Send Files").clicked() {
                            let paths = if snap.staged_send_paths.is_empty() {
                                rfd::FileDialog::new().pick_files().unwrap_or_default()
                            } else {
                                snap.staged_send_paths.clone()
                            };
                            if !paths.is_empty() {
                                match send_ipc_command(&IpcRequest::SendFiles {
                                    peer_id: peer.id.clone(),
                                    paths,
                                }) {
                                    Ok(_) => {
                                        app.status_banner = format!("Transfer started to {}", peer.name);
                                        app.tab = super::NavTab::Transfers;
                                    }
                                    Err(e) => app.status_banner = e,
                                }
                            }
                        }

                        if ui.button("Send Clipboard").clicked() {
                            let request = IpcRequest::SendClipboard {
                                peer_id: peer.id.clone(),
                            };
                            let name = peer.name.clone();
                            app.run_in_background(move || {
                                UiEvent::Banner(match send_ipc_command(&request) {
                                    Ok(_) => format!("Clipboard sent to {name}"),
                                    Err(e) => e,
                                })
                            });
                        }

                        if !peer.trusted && ui.button("Pair").clicked() {
                            app.status_banner = format!("Contacting {}...", peer.name);
                            let peer_id = peer.id.clone();
                            let peer_name = peer.name.clone();
                            app.run_in_background(move || {
                                match send_ipc_command(&IpcRequest::InitiatePair {
                                    peer_id: peer_id.clone(),
                                }) {
                                    Ok(IpcResponse::PairInitiated { sas_code, .. }) => {
                                        UiEvent::PairStarted {
                                            peer_id,
                                            peer_name,
                                            sas_code,
                                        }
                                    }
                                    Ok(_) => UiEvent::Banner("Unexpected reply".into()),
                                    Err(e) => UiEvent::Banner(e),
                                }
                            });
                        }
                    });
                });
            });
            ui.add_space(4.0);
        }
    }

    ui.add_space(12.0);
    ui.separator();
    ui.heading("Browser Web Portal (No-Install Fallback)");
    if !snap.portal.active {
        if ui.button("Start Local Web Portal").clicked() {
            let paths = rfd::FileDialog::new().pick_files().unwrap_or_default();
            if let Err(e) = send_ipc_command(&IpcRequest::TogglePortal {
                enable: true,
                share_paths: paths,
            }) {
                app.status_banner = e;
            }
            app.refresh_snapshot();
        }
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(format!("URL: {}", snap.portal.url));
                ui.heading(format!("Code: {}", snap.portal.pin_code));
                ui.small("Unencrypted HTTP — use only on trusted networks. Auto-stops after 10 min idle.");
                if ui.button("Stop Web Portal").clicked() {
                    let _ = send_ipc_request(&IpcRequest::TogglePortal {
                        enable: false,
                        share_paths: Vec::new(),
                    });
                    app.refresh_snapshot();
                }
            });
        });
    }
}
