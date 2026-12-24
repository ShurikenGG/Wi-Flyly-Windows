#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn is_context_menu_enabled() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_READ};
        let subkey = to_wide(r"Software\Classes\*\shell\WiFlyly");
        let mut hkey = std::ptr::null_mut();
        let res = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if res == 0 {
            unsafe { RegCloseKey(hkey) };
            return true;
        }
    }
    false
}

pub fn set_context_menu_enabled(enable: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .to_string();
        let cmd = format!("\"{exe}\" --send \"%1\"");

        let paths = [
            r"Software\Classes\*\shell\WiFlyly",
            r"Software\Classes\Directory\shell\WiFlyly",
        ];

        if enable {
            for base in paths {
                reg_set_default(base, "Send with Wi-Flyly")?;
                reg_set_str(base, "Icon", &exe)?;
                reg_set_default(&format!(r"{base}\command"), &cmd)?;
            }
        } else {
            for base in paths {
                reg_delete_tree(base);
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Ok(())
    }
}

#[cfg(windows)]
fn reg_set_default(subkey: &str, value: &str) -> Result<(), String> {
    reg_set_str(subkey, "", value)
}

#[cfg(windows)]
fn reg_set_str(subkey: &str, name: &str, value: &str) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    let w_sub = to_wide(subkey);
    let w_name = to_wide(name);
    let w_val = to_wide(value);
    let mut hkey = std::ptr::null_mut();

    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            w_sub.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(format!("RegCreateKeyExW failed ({status})"));
    }
    let byte_len = (w_val.len() * 2) as u32;
    let set_res = unsafe {
        RegSetValueExW(
            hkey,
            if name.is_empty() { std::ptr::null() } else { w_name.as_ptr() },
            0,
            REG_SZ,
            w_val.as_ptr() as *const u8,
            byte_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if set_res != 0 {
        return Err(format!("RegSetValueExW failed ({set_res})"));
    }
    Ok(())
}

#[cfg(windows)]
fn reg_delete_tree(subkey: &str) {
    use windows_sys::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};
    let w_sub = to_wide(subkey);
    unsafe {
        RegDeleteTreeW(HKEY_CURRENT_USER, w_sub.as_ptr());
    }
}
