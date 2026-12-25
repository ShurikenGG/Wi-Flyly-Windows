use std::path::PathBuf;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, TrayIconBuilder};

pub fn spawn_ui_process() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).arg("--ui").spawn();
    }
}

pub fn open_folder(path: &PathBuf) {
    let _ = std::fs::create_dir_all(path);
    let _ = std::process::Command::new("explorer").arg(path).spawn();
}

/// Returns false if another process already holds the named lock. The handle is
/// kept open until this process exits.
pub fn acquire_single_instance(name: &str) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let wide = to_wide(name);
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        !handle.is_null() && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        true
    }
}

/// Brings an already open window to the front.
pub fn focus_window(title: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE,
        };
        let wide = to_wide(title);
        let hwnd = unsafe { FindWindowW(std::ptr::null(), wide.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                }
                SetForegroundWindow(hwnd);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = title;
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn run_tray_loop(download_dir: impl Fn() -> PathBuf, on_quit: impl Fn() + Send + 'static) {
    let menu = Menu::new();
    let item_open = MenuItem::new("Open Wi-Flyly", true, None);
    let item_folder = MenuItem::new("Open Downloads Folder", true, None);
    let item_quit = MenuItem::new("Quit Wi-Flyly", true, None);

    let _ = menu.append(&item_open);
    let _ = menu.append(&item_folder);
    let _ = menu.append(&item_quit);

    let icon = build_fallback_icon();
    let _tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Wi-Flyly — Local Wi-Fi File Transfer")
        .with_icon(icon)
        .build();

    let open_id = item_open.id().clone();
    let folder_id = item_folder.id().clone();
    let quit_id = item_quit.id().clone();

    let rx = MenuEvent::receiver();

    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
        };
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        loop {
            while unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if let Ok(ev) = rx.try_recv() {
                if ev.id == open_id {
                    spawn_ui_process();
                } else if ev.id == folder_id {
                    open_folder(&download_dir());
                } else if ev.id == quit_id {
                    on_quit();
                    std::process::exit(0);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

fn build_fallback_icon() -> Icon {
    // 16x16 RGBA crisp blue badge icon so no external .ico is required to compile
    let w = 16u32;
    let h = 16u32;
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            let dx = x as i32 - 8;
            let dy = y as i32 - 8;
            if dx * dx + dy * dy <= 49 {
                rgba.extend_from_slice(&[59, 130, 246, 255]); // #3B82F6
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    Icon::from_rgba(rgba, w, h).expect("Valid RGBA tray icon")
}
