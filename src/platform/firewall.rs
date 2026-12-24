use std::process::Command;

pub fn add_local_subnet_firewall_rules() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .to_string();

    let script = format!(
        "netsh advfirewall firewall delete rule name='Wi-Flyly Local' >$null 2>&1; \
         netsh advfirewall firewall add rule name='Wi-Flyly Local' dir=in action=allow program='{exe}' enable=yes profile=private,domain remoteip=LocalSubnet"
    );

    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile -Command \"{script}\"'"),
        ])
        .status()
        .map_err(|e| format!("Elevation failed: {e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err("Firewall rule setup was cancelled or failed".into())
    }
}
