pub mod devices;
pub mod history;
pub mod settings;
pub mod theme;
pub mod transfers;

use crate::ipc::{
    send_ipc_command, send_ipc_request, CoreStateSnapshot, IpcRequest, IpcResponse,
};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum NavTab {
    Devices,
    Transfers,
    History,
    Settings,
}

/// Result of a request that ran on a background thread.
pub enum UiEvent {
    Banner(String),
    PairStarted {
        peer_id: String,
        peer_name: String,
        sas_code: String,
    },
}

pub struct WiFlylyUiApp {
    pub tab: NavTab,
    pub snapshot: Option<CoreStateSnapshot>,
    pub last_poll: Instant,
    pub status_banner: String,
    pub outgoing_pair_modal: Option<(String, String, String, bool)>, // (peer_id, peer_name, sas_code, trust)
    pub incoming_trust_checks: std::collections::HashMap<String, bool>,
    events_tx: mpsc::Sender<UiEvent>,
    events_rx: mpsc::Receiver<UiEvent>,
    pub drop_mini_mode: bool,
    pub edit_device_name: String,
    pub name_initialized: bool,
}

impl Default for WiFlylyUiApp {
    fn default() -> Self {
        let (events_tx, events_rx) = mpsc::channel();
        Self {
            events_tx,
            events_rx,
            tab: NavTab::Devices,
            snapshot: None,
            last_poll: Instant::now() - Duration::from_secs(5),
            status_banner: String::new(),
            outgoing_pair_modal: None,
            incoming_trust_checks: std::collections::HashMap::new(),
            drop_mini_mode: false,
            edit_device_name: String::new(),
            name_initialized: false,
        }
    }
}

impl WiFlylyUiApp {
    pub fn refresh_snapshot(&mut self) {
        if let Ok(IpcResponse::Snapshot(snap)) = send_ipc_request(&IpcRequest::GetSnapshot) {
            if !self.name_initialized {
                self.edit_device_name = snap.config.device_name.clone();
                self.name_initialized = true;
            }
            self.snapshot = Some(snap);
        }
        self.last_poll = Instant::now();
    }

    /// Runs slow work off the UI thread so the window never freezes.
    pub fn run_in_background(&self, job: impl FnOnce() -> UiEvent + Send + 'static) {
        let tx = self.events_tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
    }

    fn handle_events(&mut self) {
        while let Ok(event) = self.events_rx.try_recv() {
            match event {
                UiEvent::Banner(text) => self.status_banner = text,
                UiEvent::PairStarted {
                    peer_id,
                    peer_name,
                    sas_code,
                } => {
                    self.status_banner.clear();
                    self.outgoing_pair_modal = Some((peer_id, peer_name, sas_code, true));
                }
            }
            self.refresh_snapshot();
        }
    }

    pub fn collect_dropped_paths(ctx: &egui::Context) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        ctx.input(|i| {
            for f in &i.raw.dropped_files {
                if let Some(p) = &f.path {
                    paths.push(p.clone());
                }
            }
        });
        paths
    }
}

impl eframe::App for WiFlylyUiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.last_poll.elapsed() >= Duration::from_millis(500) {
            self.refresh_snapshot();
        }
        self.handle_events();
        ctx.request_repaint_after(Duration::from_millis(500));

        if let Some(snap) = &self.snapshot {
            theme::apply_theme(ctx, snap.config.dark_theme);
        }

        let dropped = Self::collect_dropped_paths(ctx);
        if !dropped.is_empty() {
            let _ = send_ipc_request(&IpcRequest::StagePaths(dropped));
            self.tab = NavTab::Devices;
            self.refresh_snapshot();
        }

        // Incoming 4-digit SAS Pairing Modal
        if let Some(snap) = self.snapshot.clone() {
            if let Some(prompt) = snap.pair_prompts.first() {
                egui::Window::new("Confirm Device Pairing")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.label(format!(
                            "{} ({}) wants to connect.",
                            prompt.peer_name, prompt.peer_os
                        ));
                        ui.add_space(8.0);
                        ui.label("Verify this 4-digit code matches both screens:");
                        ui.heading(&prompt.sas_code);
                        ui.add_space(8.0);

                        let mut trust = *self
                            .incoming_trust_checks
                            .entry(prompt.pair_id.clone())
                            .or_insert(true);
                        if ui
                            .checkbox(&mut trust, "Trust this device for future transfers")
                            .changed()
                        {
                            self.incoming_trust_checks
                                .insert(prompt.pair_id.clone(), trust);
                        }
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            if ui.button("Match & Accept").clicked() {
                                let _ = send_ipc_request(&IpcRequest::ResolveIncomingPair {
                                    pair_id: prompt.pair_id.clone(),
                                    accepted: true,
                                    trust,
                                });
                                self.refresh_snapshot();
                            }
                            if ui.button("Cancel").clicked() {
                                let _ = send_ipc_request(&IpcRequest::ResolveIncomingPair {
                                    pair_id: prompt.pair_id.clone(),
                                    accepted: false,
                                    trust: false,
                                });
                                self.refresh_snapshot();
                            }
                        });
                    });
            }
        }

        // Outgoing 4-digit SAS Pairing Modal
        if let Some((peer_id, peer_name, sas_code, mut trust)) = self.outgoing_pair_modal.clone() {
            let mut close_modal = false;
            egui::Window::new("Verify Pairing Code")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Confirm this code is shown on {peer_name}:"));
                    ui.add_space(8.0);
                    ui.heading(&sas_code);
                    ui.add_space(8.0);
                    ui.checkbox(&mut trust, "Trust this device");
                    self.outgoing_pair_modal =
                        Some((peer_id.clone(), peer_name.clone(), sas_code.clone(), trust));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Codes Match").clicked() {
                            self.status_banner = format!("Waiting for {peer_name} to accept...");
                            let request = IpcRequest::ConfirmOutgoingPair {
                                peer_id: peer_id.clone(),
                                pair_id: String::new(),
                                trust,
                            };
                            let name = peer_name.clone();
                            self.run_in_background(move || {
                                UiEvent::Banner(match send_ipc_command(&request) {
                                    Ok(_) => format!("Paired with {name}"),
                                    Err(e) => e,
                                })
                            });
                            close_modal = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close_modal = true;
                        }
                    });
                });
            if close_modal {
                self.outgoing_pair_modal = None;
                self.refresh_snapshot();
            }
        }

        egui::TopBottomPanel::top("nav_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Wi-Flyly");
                ui.separator();
                ui.selectable_value(&mut self.tab, NavTab::Devices, "Devices");
                ui.selectable_value(&mut self.tab, NavTab::Transfers, "Transfers");
                ui.selectable_value(&mut self.tab, NavTab::History, "History");
                ui.selectable_value(&mut self.tab, NavTab::Settings, "Settings");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .selectable_label(self.drop_mini_mode, "Pin Drop Target")
                        .clicked()
                    {
                        self.drop_mini_mode = !self.drop_mini_mode;
                        ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                            if self.drop_mini_mode {
                                egui::WindowLevel::AlwaysOnTop
                            } else {
                                egui::WindowLevel::Normal
                            },
                        ));
                    }
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            if !self.status_banner.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_BLUE, &self.status_banner);
                ui.add_space(4.0);
            }

            let Some(snap) = self.snapshot.clone() else {
                ui.label("Connecting to Wi-Flyly background service...");
                return;
            };

            match self.tab {
                NavTab::Devices => devices::render(self, ui, &snap),
                NavTab::Transfers => transfers::render(self, ui, &snap),
                NavTab::History => history::render(self, ui, &snap),
                NavTab::Settings => settings::render(self, ui, &snap),
            }
        });
    }
}
