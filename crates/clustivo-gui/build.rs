//! Build script for `clustivo-gui` (Windows icon resource hook).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(target_os = "windows")]
    {
        let icon_path = std::path::Path::new("../../assets/icons/clustivo.ico");
        if icon_path.exists() {
            println!("cargo:rerun-if-changed=../../assets/icons/clustivo.ico");
            let mut res = winresource::WindowsResource::new();
            res.set_icon("../../assets/icons/clustivo.ico");
            if let Err(err) = res.compile() {
                println!("cargo:warning=failed to embed clustivo.ico Windows resource: {err}");
            }
        }
    }
}
