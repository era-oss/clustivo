//! Desktop GUI binary entrypoint for `clustivo`.
//!
//! Sole binary crate enabling `k8s-openapi/v1_34` and installing the process-wide
//! `rustls::crypto::aws_lc_rs::default_provider()` before any TLS or `kube::Client` runs.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use clustivo_types::{Language, ThemeKind};

#[derive(Debug, Default)]
struct CliArgs {
    demo: bool,
    kubeconfig: Option<PathBuf>,
    context: Option<String>,
    theme: Option<ThemeKind>,
    lang: Option<Language>,
    read_only: bool,
    screenshot: Option<(String, PathBuf)>,
}

fn parse_cli_args() -> CliArgs {
    let mut parsed = CliArgs::default();
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--demo" => parsed.demo = true,
            "--read-only" | "--readonly" => parsed.read_only = true,
            "--kubeconfig" => {
                if let Some(p) = args.next() {
                    parsed.kubeconfig = Some(PathBuf::from(p));
                }
            }
            "--context" => {
                parsed.context = args.next();
            }
            "--theme" => {
                if let Some(t) = args.next() {
                    parsed.theme = match t.to_ascii_lowercase().as_str() {
                        "dark" | "adaptive" => Some(ThemeKind::Adaptive),
                        "light" | "studio-light" => Some(ThemeKind::StudioLight),
                        "high-contrast" | "aaa" => Some(ThemeKind::HighContrast),
                        "k9s-dense" | "k9s" => Some(ThemeKind::K9sDense),
                        _ => None,
                    };
                }
            }
            "--lang" => {
                if let Some(l) = args.next() {
                    parsed.lang = match l.to_ascii_lowercase().as_str() {
                        "en" => Some(Language::En),
                        "vi" => Some(Language::Vi),
                        _ => None,
                    };
                }
            }
            "--screenshot" => {
                if let (Some(scene), Some(out)) = (args.next(), args.next()) {
                    parsed.screenshot = Some((scene, PathBuf::from(out)));
                }
            }
            _ => {}
        }
    }

    parsed
}

fn has_available_kubeconfig(cli_path: Option<&PathBuf>) -> bool {
    if let Some(p) = cli_path {
        return p.exists();
    }
    if let Ok(env_kc) = std::env::var("KUBECONFIG")
        && !env_kc.trim().is_empty()
    {
        return clustivo_platform::process::split_kubeconfig_env(&env_kc)
            .into_iter()
            .any(|p| p.exists());
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| PathBuf::from(h).join(".kube").join("config"))
        .is_some_and(|p| p.exists())
}

#[cfg(feature = "rune-ui")]
fn main() {
    use std::sync::Arc;

    use clustivo_core::{CoreBackend, MockCoreBackend, RealCoreBackend};
    use clustivo_gui::{GuiState, preview, run_gui_headless_preview, run_gui_with_handle};
    use clustivo_types::ClusterId;

    // Install process-wide rustls CryptoProvider before any TLS handshake or kube::Client starts.
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());

    drop(
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .try_init(),
    );

    let cli = parse_cli_args();

    // Pure-CPU headless screenshot export (`--screenshot <scene> <out.png>`)
    if let Some((scene, out_path)) = &cli.screenshot {
        let mut state = preview::build_mock_preview_state(scene);
        if let Some(t) = cli.theme {
            state.config.theme = t;
        }
        if let Some(l) = cli.lang {
            state.config.language = l;
        }
        if cli.read_only {
            state.config.global_read_only = true;
        }
        let dark = state.config.theme != ThemeKind::StudioLight;
        let viewport = preview::PREVIEW_SCENES
            .iter()
            .find(|s| s.id == scene.as_str())
            .map_or((1280.0, 800.0), |s| s.viewport);

        let mut rt = rune::Runtime::new(
            state,
            clustivo_gui::view_gui,
            viewport,
            rune::Env::new(dark, 1.0),
        );
        match preview::render_runtime_png_cpu(&mut rt, out_path) {
            Ok((w, h)) => {
                println!(
                    "Rendered scene `{scene}` ({w}x{h}) -> {}",
                    out_path.display()
                );
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("clustivo screenshot failed: {err}");
                std::process::exit(1);
            }
        }
    }

    if rune::is_headless() {
        run_gui_headless_preview();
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

    let use_demo = cli.demo || !has_available_kubeconfig(cli.kubeconfig.as_ref());
    let (backend, mut initial_gui): (Arc<dyn CoreBackend>, GuiState) = if use_demo {
        let mock = MockCoreBackend::new();
        let gui = preview::hydrate_gui_from_mock(&mock);
        (Arc::new(mock), gui)
    } else {
        match RealCoreBackend::new() {
            Ok(b) => {
                b.apply_session_overrides(cli.kubeconfig.as_deref(), cli.read_only);
                let gui = GuiState::new(b.profile(), b.config());
                (Arc::new(b), gui)
            }
            Err(err) => {
                eprintln!(
                    "clustivo failed to initialize RealCoreBackend ({err}), falling back to --demo"
                );
                let mock = MockCoreBackend::new();
                let gui = preview::hydrate_gui_from_mock(&mock);
                (Arc::new(mock), gui)
            }
        }
    };

    if use_demo && let Some(kc) = cli.kubeconfig {
        initial_gui
            .config
            .kubeconfig_paths
            .push(kc.display().to_string());
    }
    if let Some(ctx_name) = cli.context {
        initial_gui.select_cluster_local(ClusterId::from(ctx_name));
    }
    if let Some(theme) = cli.theme {
        initial_gui.config.theme = theme;
    }
    if let Some(lang) = cli.lang {
        initial_gui.config.language = lang;
    }
    if cli.read_only {
        initial_gui.config.global_read_only = true;
    }

    let handle = rt.handle().clone();
    let _rt = rt;
    run_gui_with_handle(backend, handle, initial_gui);
}

#[cfg(not(feature = "rune-ui"))]
fn main() {
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    drop(
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .try_init(),
    );
    let _ = parse_cli_args();
    let _ = has_available_kubeconfig(None);
    eprintln!("clustivo requires the `rune-ui` feature to launch the desktop UI.");
    std::process::exit(1);
}
