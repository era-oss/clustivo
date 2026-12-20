//! Desktop GUI binary entrypoint for `clustivo`.
//!
//! Sole binary crate enabling `k8s-openapi/v1_34` and installing the process-wide
//! `rustls::crypto::aws_lc_rs::default_provider()` before any TLS or `kube::Client` runs.
//!
//! Supports:
//! - F-17 Pure-Rust Staged-Update Trampoline (`--apply-staged-update --manifest <path>`)
//!   and Post-Update Handoff (`--post-update-handoff`) with 5s lock retry & startup rollback check
//! - F-16.5 Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`)
//! - Pure-CPU screenshot export (`--screenshot <scene> <out.png>`) & demo/live GUI launch

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clustivo_gui::cli::{CliArgs, execute_headless_cli, run_trampoline_from_manifest};
#[cfg(feature = "rune-ui")]
use clustivo_gui::cli::{
    has_available_kubeconfig, process_post_update_startup, validate_explicit_kubeconfig,
};

fn parse_cli_or_exit() -> CliArgs {
    match CliArgs::parse_env() {
        Ok(cli) => cli,
        Err(err) => {
            eprintln!("clustivo: {err}\n\n{}", CliArgs::usage());
            std::process::exit(2);
        }
    }
}

fn handle_early_cli_modes(cli: &CliArgs) {
    if cli.show_help {
        println!("{}", CliArgs::usage());
        std::process::exit(0);
    }

    if cli.show_version {
        println!("clustivo {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }

    if cli.apply_staged_update {
        let Some(manifest_path) = cli.manifest.as_deref() else {
            eprintln!("clustivo --apply-staged-update requires --manifest <path>");
            std::process::exit(1);
        };
        match run_trampoline_from_manifest(manifest_path) {
            Ok(msg) => {
                println!("{msg}");
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("clustivo staged-update trampoline failed: {err}");
                std::process::exit(1);
            }
        }
    }

    if cli.has_headless_cli_command() {
        match execute_headless_cli(cli) {
            Ok(output) => {
                if !output.is_empty() {
                    println!("{output}");
                }
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("clustivo CLI command failed: {err}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(feature = "rune-ui")]
fn main() {
    use std::sync::Arc;

    use clustivo_core::{CoreBackend, MockCoreBackend, RealCoreBackend};
    use clustivo_gui::{
        GuiState, GuiToastLevel, preview, run_gui_headless_preview, run_gui_with_handle,
    };
    use clustivo_i18n::{tr, tr_fmt};
    use clustivo_platform::StandardPaths;
    use clustivo_platform::updater::trampoline::{
        NORMAL_LAUNCH_LOCK_RETRY_MAX, POST_UPDATE_LOCK_RETRY_MAX,
        acquire_single_instance_with_retry,
    };
    use clustivo_types::{ClusterId, ThemeKind};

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

    let cli = parse_cli_or_exit();
    handle_early_cli_modes(&cli);

    // Pure-CPU headless screenshot export (`--screenshot <scene> <out.png>`)
    if let Some((scene, out_path)) = &cli.screenshot {
        if let Err(err) = preview::validate_preview_scene(scene) {
            eprintln!("clustivo: {err}");
            std::process::exit(2);
        }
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
        return;
    }

    // Single-instance handoff: 5s retry window on `--post-update-handoff`, 3s normal launch.
    let retry_budget = if cli.post_update_handoff {
        POST_UPDATE_LOCK_RETRY_MAX
    } else {
        NORMAL_LAUNCH_LOCK_RETRY_MAX
    };
    if !acquire_single_instance_with_retry(
        retry_budget,
        || rune::single_instance("dev.clustivo.app"),
        |d| {
            let (_tx, rx) = std::sync::mpsc::channel::<()>();
            let _timed_out = rx.recv_timeout(d).is_err();
        },
    ) {
        return;
    }

    // F-17 Startup boot confirmation (`AppliedUnverified -> Confirmed`), rollback check & cleanup.
    let current_exe = std::env::current_exe().ok();
    let startup_update = StandardPaths::resolve()
        .ok()
        .map(|paths| process_post_update_startup(&paths, current_exe.as_deref()))
        .unwrap_or_default();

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

    if let Err(err) = validate_explicit_kubeconfig(&cli) {
        eprintln!("clustivo: {err}");
        std::process::exit(1);
    }

    let use_demo = cli.demo || (cli.kubeconfig.is_none() && !has_available_kubeconfig(None));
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
                if cli.kubeconfig.is_some() {
                    eprintln!("clustivo failed to initialize RealCoreBackend: {err}");
                    std::process::exit(1);
                }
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

    if let Some(ver) = startup_update.confirmed_version {
        let lang = initial_gui.config.language;
        let msg = tr_fmt(lang, "update.confirmed_toast", &[("ver", &ver)]);
        initial_gui.push_toast(
            GuiToastLevel::Success,
            tr(lang, "update.updater_title"),
            msg,
        );
    }
    if let Some((ver, reason)) = startup_update.rollback_notice {
        let lang = initial_gui.config.language;
        initial_gui.update_rollback_notice = Some((ver.clone(), reason.clone()));
        let msg = tr_fmt(
            lang,
            "update.rollback_body",
            &[("ver", &ver), ("reason", &reason)],
        );
        initial_gui.push_toast(GuiToastLevel::Warn, tr(lang, "update.updater_title"), msg);
    }

    let handle = rt.handle().clone();
    run_gui_with_handle(backend, handle, initial_gui);
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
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
    let cli = parse_cli_or_exit();
    handle_early_cli_modes(&cli);
    eprintln!(
        "clustivo requires the `rune-ui` feature to launch the desktop UI (or pass --snapshot / --sanitize / --diff / --apply-staged-update)."
    );
    std::process::exit(1);
}
