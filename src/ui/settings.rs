use super::WiFlylyUiApp;
use crate::ipc::{send_ipc_request, CoreStateSnapshot, IpcRequest};
use crate::platform::{firewall, registry};
use eframe::egui;

pub fn render(app: &mut WiFlylyUiApp, ui: &mut egui::Ui, snap: &CoreStateSnapshot) {
    let mut cfg = snap.config.clone();
    let mut changed = false;

    ui.heading("Device & Storage");
    ui.horizontal(|ui| {
        ui.label("Device Name:");
        ui.text_edit_singleline(&mut app.edit_device_name);
        if ui.button("Save").clicked() && !app.edit_device_name.trim().is_empty() {
            cfg.device_name = app.edit_device_name.trim().to_string();
            changed = true;
        }
    });

    ui.horizontal(|ui| {
        ui.label(format!("Save Folder: {}", cfg.download_dir.display()));
        if ui.button("Change...").clicked() {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                cfg.download_dir = dir;
                changed = true;
            }
        }
    });

    if ui
        .checkbox(
            &mut cfg.auto_sort,
            "Auto-sort incoming files into subfolders (Images, Videos, Documents, APKs, Audio)",
        )
        .changed()
    {
        changed = true;
    }

    if ui
        .checkbox(&mut cfg.discoverable, "Discoverable on local Wi-Fi")
        .changed()
    {
        changed = true;
    }

    if ui
        .checkbox(
            &mut cfg.clipboard_auto_sync,
            "Auto-sync clipboard with trusted devices",
        )
        .changed()
    {
        changed = true;
    }

    if ui.checkbox(&mut cfg.dark_theme, "Dark theme").changed() {
        changed = true;
    }

    if changed {
        let _ = send_ipc_request(&IpcRequest::UpdateConfig(cfg.clone()));
        app.refresh_snapshot();
    }

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Windows Integration");

    let mut ctx_enabled = registry::is_context_menu_enabled();
    if ui
        .checkbox(
            &mut ctx_enabled,
            "Add \"Send with Wi-Flyly\" to Windows Explorer right-click menu",
        )
        .changed()
    {
        match registry::set_context_menu_enabled(ctx_enabled) {
            Ok(()) => app.status_banner = "Explorer menu updated.".into(),
            Err(e) => app.status_banner = e,
        }
    }

    if ui
        .button("Configure Windows Firewall (Local Subnet Only)")
        .clicked()
    {
        match firewall::add_local_subnet_firewall_rules() {
            Ok(()) => app.status_banner = "Firewall rules added for local subnet.".into(),
            Err(e) => app.status_banner = e,
        }
    }

    ui.add_space(10.0);
    ui.separator();
    ui.heading("Trusted Devices");
    ui.small(format!("This PC Fingerprint: {}", snap.own_id));
    ui.add_space(4.0);

    if cfg.trusted_peers.is_empty() {
        ui.label("No trusted devices saved.");
    } else {
        for peer in cfg.trusted_peers.values() {
            ui.horizontal(|ui| {
                ui.label(format!("{} ({})", peer.name, peer.os));
                if ui.button("Revoke").clicked() {
                    let _ = send_ipc_request(&IpcRequest::RemoveTrustedPeer(peer.id.clone()));
                    app.refresh_snapshot();
                }
            });
        }
    }
}
