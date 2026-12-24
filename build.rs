fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_manifest_file("assets/app.manifest");
        if std::path::Path::new("assets/icon.ico").exists() {
            res.set_icon("assets/icon.ico");
        }
        res.set("ProductName", "Wi-Flyly");
        res.set("FileDescription", "Wi-Flyly Local Wi-Fi File Transfer");
        let _ = res.compile();
    }
}
