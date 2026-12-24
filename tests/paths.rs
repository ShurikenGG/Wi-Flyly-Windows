use std::path::Path;
use wiflyly::storage::{category_subfolder, sanitize_relative_path};

#[test]
fn blocks_traversal_and_absolute_paths() {
    assert!(sanitize_relative_path("../secret.txt").is_err());
    assert!(sanitize_relative_path("/etc/passwd").is_err());
    assert!(sanitize_relative_path("C:\\Windows\\win.ini").is_err());
}

#[test]
fn cleans_windows_reserved_and_illegal_chars() {
    let cleaned = sanitize_relative_path("Trip:2026/CON.txt").unwrap();
    assert_eq!(cleaned, Path::new("Trip_2026/_CON.txt"));
}

#[test]
fn categorizes_media_and_apks() {
    assert_eq!(category_subfolder("image/jpeg", "photo.jpg"), "Images");
    assert_eq!(category_subfolder("video/mp4", "clip.mp4"), "Videos");
    assert_eq!(category_subfolder("application/octet-stream", "app.apk"), "APKs");
    assert_eq!(category_subfolder("application/pdf", "doc.pdf"), "Documents");
}
