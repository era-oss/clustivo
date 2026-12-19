//! Desktop GUI binary entrypoint for `clustivo`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(feature = "rune-ui")]
fn main() {
    use std::sync::Arc;

    use clustivo_core::{CoreBackend, RealCoreBackend};

    // Install process-wide rustls CryptoProvider before any TLS handshake or kube::Client starts.
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());

    if rune::is_headless() {
        clustivo_gui::app::run_gui_headless_preview();
    }

    if !rune::single_instance("dev.clustivo.app") {
        return;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("clustivo failed to initialize async runtime: {err}");
            std::process::exit(1);
        }
    };

    let backend: Arc<dyn CoreBackend> = match RealCoreBackend::new() {
        Ok(b) => Arc::new(b),
        Err(err) => {
            eprintln!("clustivo failed to initialize core backend: {err}");
            std::process::exit(1);
        }
    };

    let handle = rt.handle().clone();
    let _rt = rt;
    clustivo_gui::app::run_gui_with_handle(backend, handle);
}

#[cfg(not(feature = "rune-ui"))]
fn main() {
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    eprintln!("clustivo requires the `rune-ui` feature to launch the desktop UI.");
    std::process::exit(1);
}
