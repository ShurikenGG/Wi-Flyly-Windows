use base64::{engine::general_purpose::STANDARD, Engine};
use std::process::Command;

/// PowerShell's -EncodedCommand takes base64 UTF-16LE, which avoids all the
/// nested quoting problems with paths that contain spaces or apostrophes.
fn encode_powershell(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    STANDARD.encode(bytes)
}

pub fn add_local_subnet_firewall_rules() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .replace('\'', "''");

    let elevated = format!(
        "netsh advfirewall firewall delete rule name='Wi-Flyly Local' | Out-Null; \
         netsh advfirewall firewall add rule name='Wi-Flyly Local' dir=in action=allow \
         program='{exe}' enable=yes profile='private,domain' remoteip=LocalSubnet | Out-Null; \
         exit $LASTEXITCODE"
    );
    let launcher = format!(
        "$ErrorActionPreference = 'Stop'; \
         $p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden \
         -ArgumentList '-NoProfile','-EncodedCommand','{}'; exit $p.ExitCode",
        encode_powershell(&elevated)
    );

    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-EncodedCommand", &encode_powershell(&launcher)]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let status = command
        .status()
        .map_err(|e| format!("Elevation failed: {e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err("Firewall rule setup was cancelled or failed".into())
    }
}
