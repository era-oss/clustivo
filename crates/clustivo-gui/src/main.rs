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

use clustivo_gui::cli::{
    CliArgs, execute_headless_cli, run_daemon_foreground, run_daemon_subcommand,
    run_mcp_stdio_foreground, run_trampoline_from_manifest, run_web_server_foreground,
};
#[cfg(feature = "rune-ui")]
use clustivo_gui::cli::{
    has_available_kubeconfig, process_post_update_startup, validate_explicit_kubeconfig,
};

/// Standard macOS Homebrew binary prefixes appended when Finder/Spotlight launches provide
/// only `/usr/bin:/bin:/usr/sbin:/sbin` (`XPLAT-07`).
#[cfg(any(target_os = "macos", test))]
const MACOS_STANDARD_BIN_PREFIXES: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

/// Merges a resolved macOS login-shell `PATH`, standard Homebrew prefixes, and the existing
/// process `PATH` while preserving precedence and removing duplicates.
#[cfg(any(target_os = "macos", test))]
fn merge_macos_login_path(login_path: Option<&str>, current_path: Option<&str>) -> String {
    let mut merged: Vec<&str> = Vec::new();
    let iter = login_path
        .into_iter()
        .flat_map(|raw| raw.split(':'))
        .chain(MACOS_STANDARD_BIN_PREFIXES.iter().copied())
        .chain(current_path.into_iter().flat_map(|raw| raw.split(':')));

    for entry in iter {
        let trimmed = entry.trim();
        if !trimmed.is_empty() && !merged.contains(&trimmed) {
            merged.push(trimmed);
        }
    }

    merged.join(":")
}

/// Synchronously hydrates the macOS GUI process `PATH` from the user's login shell and standard
/// Homebrew prefixes before constructing the Tokio runtime or spawning any thread (`XPLAT-07`).
#[cfg(target_os = "macos")]
fn hydrate_macos_process_path_before_runtime() {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let shell = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/bin/zsh".to_owned());

    let login_path = clustivo_platform::process::std_command_no_window(&shell)
        .args(["-lc", "printf '%s' \"$PATH\""])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()
        .and_then(|mut child| {
            let deadline = Instant::now() + Duration::from_secs(2);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            drop(child.kill());
                            drop(child.wait());
                            break None;
                        }
                        let (_tx, rx) = std::sync::mpsc::channel::<()>();
                        let _timed_out = rx.recv_timeout(Duration::from_millis(20)).is_err();
                    }
                    Err(_) => {
                        drop(child.kill());
                        drop(child.wait());
                        break None;
                    }
                }
            }?;
            if !status.success() {
                return None;
            }
            let mut stdout = child.stdout.take()?;
            let mut buf = String::new();
            stdout.read_to_string(&mut buf).ok()?;
            let trimmed = buf.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });

    let current_path = std::env::var("PATH").ok();
    let merged = merge_macos_login_path(login_path.as_deref(), current_path.as_deref());
    if !merged.is_empty() {
        // SAFETY: Called once at the very beginning of `main()` while the process is strictly
        // single-threaded (before constructing the Tokio runtime or spawning any background
        // thread), so mutating `PATH` cannot race with concurrent `std::env` reads or writes.
        unsafe {
            std::env::set_var("PATH", merged);
        }
    }
}

/// Ensures `kube-client`'s internal exec-credential plugin spawner passes `CREATE_NO_WINDOW`
/// on Windows GUI builds so token refreshes never flash console windows (`XPLAT-08`).
#[cfg(windows)]
fn configure_windows_kube_exec_no_window() {
    if std::env::var_os("KUBE_RS_UNSTABLE_CREATE_NO_WINDOW").is_none() {
        // SAFETY: Called once at the very beginning of `main()` while the process is strictly
        // single-threaded (before constructing the Tokio runtime or spawning any background
        // thread), so setting `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW` cannot race with concurrent
        // `std::env` access.
        unsafe {
            std::env::set_var("KUBE_RS_UNSTABLE_CREATE_NO_WINDOW", "1");
        }
    }
}

/// Returns `true` when `argv` is invoking `--apply-staged-update` so startup skips the 2s
/// macOS login-shell `PATH` probe (the trampoline only invokes absolute `/usr/bin/*` paths).
#[cfg(any(target_os = "macos", test))]
fn is_apply_staged_update_argv<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    args.into_iter()
        .any(|a| a.as_ref() == "--apply-staged-update")
}

/// Runs single-threaded platform environment bootstrap before any runtime or thread starts.
fn configure_platform_startup_env() {
    #[cfg(target_os = "macos")]
    {
        // Spawned daemon children already inherit the parent GUI's hydrated login-shell `PATH`,
        // and `--apply-staged-update` invokes only absolute `/usr/bin/*` tools; skipping the 2s
        // `/bin/zsh -lc` probe avoids delaying either daemon readiness or trampoline execution.
        if !clustivo_platform::is_daemon_child_env_set()
            && !is_apply_staged_update_argv(std::env::args_os())
        {
            hydrate_macos_process_path_before_runtime();
        }
    }
    #[cfg(windows)]
    configure_windows_kube_exec_no_window();
}

fn format_rfc3339_utc_ms(epoch_ms: i64) -> String {
    let clamped_ms = epoch_ms.max(0) as u64;
    let total_secs = clamped_ms / 1_000;
    let millis = clamped_ms % 1_000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = (total_secs % 86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Formats the structured startup session banner written to `clustivo.log` so tail-parsed
/// crash/panic lines inherit `session_id` and `version` while remaining suppressed from the
/// live in-app Error Logs ring buffer.
fn format_startup_session_banner(frontend: &str, session_id: &str, epoch_ms: i64) -> String {
    let ts = format_rfc3339_utc_ms(epoch_ms);
    let version = env!("CARGO_PKG_VERSION");
    let schema = clustivo_platform::LATEST_SCHEMA_VERSION;
    let target = clustivo_platform::diagnostics::current_build_target();
    let banner_prefix = if frontend == "gui" {
        "clustivo-gui session started"
    } else {
        "clustivo-cli session started"
    };
    let mut line = format!(
        "{ts}  INFO clustivo_gui: {banner_prefix} version=\"{version}\" schema={schema} session_id=\"{session_id}\" target=\"{target}\""
    );
    if let Some(git_sha) = clustivo_platform::diagnostics::current_git_sha() {
        line.push_str(&format!(" git_sha=\"{git_sha}\""));
    }
    line
}

/// Initializes Clustivo's rotating file logger (5 MiB rotation + `0o600` on Unix), benign
/// upstream warning filter, and live `TracingDiagnosticLayer`, then installs the deadlock-free
/// panic hook. In headless CLI / `--screenshot` modes, logs strictly to `stderr` so `stdout`
/// stays clean for JSON/YAML automation.
fn init_tracing(
    paths: Option<&clustivo_platform::StandardPaths>,
    frontend: &str,
    stderr_only: bool,
) {
    use std::io::Write as _;

    use clustivo_platform::diagnostics::{
        ScrubbingLogWriter, SuppressBenignUpstreamLayer, TracingDiagnosticLayer, current_epoch_ms,
        init_process_session, install_diagnostic_panic_hook, try_open_log_file,
    };
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let session_id = init_process_session(frontend);

    let opened_file = if stderr_only {
        None
    } else if frontend == "daemon" {
        paths.and_then(|p| try_open_log_file(&p.clustivo_daemon_log_file()))
    } else if frontend == "trampoline" {
        paths.and_then(|p| try_open_log_file(&p.state_dir.join("update-trampoline.log")))
    } else {
        paths.and_then(|p| try_open_log_file(&p.clustivo_log_file()))
    };

    if let Some(mut file) = opened_file {
        let banner = format_startup_session_banner(frontend, session_id, current_epoch_ms());
        drop(writeln!(file, "{banner}"));
        drop(file.flush());

        let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        let file_layer = SuppressBenignUpstreamLayer::new(
            tracing_subscriber::fmt::layer()
                .with_writer(ScrubbingLogWriter::new(file))
                .with_ansi(false)
                .with_file(true)
                .with_line_number(true),
        )
        .with_filter(env_filter);
        drop(
            tracing_subscriber::registry()
                .with(file_layer)
                .with(TracingDiagnosticLayer::global())
                .try_init(),
        );
    } else {
        let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
        let stderr_layer = SuppressBenignUpstreamLayer::new(
            tracing_subscriber::fmt::layer()
                .with_writer(ScrubbingLogWriter::new(std::io::stderr()))
                .with_ansi(false),
        )
        .with_filter(env_filter);
        drop(
            tracing_subscriber::registry()
                .with(stderr_layer)
                .with(TracingDiagnosticLayer::global())
                .try_init(),
        );
    }

    install_diagnostic_panic_hook();
}

fn parse_cli_or_exit() -> CliArgs {
    match CliArgs::parse_env() {
        Ok(cli) => cli,
        Err(err) => {
            eprintln!("clustivo: {err}\n\n{}", CliArgs::usage());
            std::process::exit(2);
        }
    }
}

fn classify_cli_frontend(cli: &CliArgs, gui_available: bool) -> (&'static str, bool) {
    if cli.run_daemon {
        ("daemon", false)
    } else if cli.web_server {
        ("web", false)
    } else if cli.apply_staged_update {
        // Detached trampoline runs with `stderr = Stdio::null()`, so route logs to a file.
        ("trampoline", false)
    } else if cli.daemon_subcommand.is_some()
        || cli.has_headless_cli_command()
        || cli.mcp_stdio
        || cli.show_help
        || cli.show_version
    {
        ("cli", true)
    } else if gui_available {
        ("gui", cli.screenshot.is_some())
    } else {
        ("cli", true)
    }
}

/// Applies `--daemon-socket <PATH>` to `CLUSTIVO_DAEMON_SOCKET` while the process is still
/// strictly single-threaded (before constructing any Tokio runtime or spawning background threads).
fn apply_daemon_socket_override_before_runtime(cli: &CliArgs) {
    if let Some(socket) = cli.daemon_socket.as_deref() {
        // SAFETY: Called once at the very beginning of `main()` while the process is strictly
        // single-threaded (before constructing the Tokio runtime or spawning any thread), so
        // setting `CLUSTIVO_DAEMON_SOCKET` cannot race with concurrent `std::env` access.
        unsafe {
            std::env::set_var(clustivo_core::daemon::CLUSTIVO_DAEMON_SOCKET_ENV, socket);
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

    if cli.run_daemon {
        match run_daemon_foreground(cli) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("clustivo daemon failed: {err}");
                std::process::exit(1);
            }
        }
    }

    if let Some(sub) = cli.daemon_subcommand {
        match run_daemon_subcommand(cli, sub) {
            Ok((exit_code, output)) => {
                if !output.is_empty() {
                    println!("{output}");
                }
                std::process::exit(exit_code);
            }
            Err(err) => {
                eprintln!("clustivo daemon command failed: {err}");
                std::process::exit(1);
            }
        }
    }

    if cli.web_server {
        match run_web_server_foreground(cli) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("clustivo web server failed: {err}");
                std::process::exit(1);
            }
        }
    }

    if cli.mcp_stdio {
        match run_mcp_stdio_foreground(cli) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("clustivo --mcp-stdio failed: {err}");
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
    configure_platform_startup_env();
    let _startup_exe = clustivo_core::daemon::init_startup_exe();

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

    let cli = parse_cli_or_exit();
    apply_daemon_socket_override_before_runtime(&cli);
    let (frontend, base_stderr_only) = classify_cli_frontend(&cli, true);
    let stderr_only = base_stderr_only || rune::is_headless();
    let resolved_paths = StandardPaths::resolve().ok();
    init_tracing(resolved_paths.as_ref(), frontend, stderr_only);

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
        if cli.post_update_handoff {
            let msg = format!(
                "post-update handoff failed to acquire single-instance lock within {}ms",
                retry_budget.as_millis()
            );
            eprintln!("clustivo: {msg}");
            if let Some(paths) = resolved_paths.as_ref() {
                clustivo_gui::cli::append_update_trampoline_log(
                    &paths.state_dir.join("update-trampoline.log"),
                    &msg,
                );
            }
            std::process::exit(1);
        }
        return;
    }

    // F-17 Startup boot confirmation (`AppliedUnverified -> Confirmed`), rollback check & cleanup.
    let current_exe = std::env::current_exe().ok();
    let startup_update = StandardPaths::resolve()
        .ok()
        .map(|paths| process_post_update_startup(&paths, current_exe.as_deref()))
        .unwrap_or_default();

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(2, 6);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("clustivo-rt")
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
    } else if !cli.no_daemon && cli.kubeconfig.is_none() && !cli.read_only {
        let daemon_or_local = match resolved_paths.as_ref() {
            Some(paths) => rt.block_on(clustivo_core::daemon::connect_gui_or_fallback_with_paths(
                paths, false,
            )),
            None => rt.block_on(clustivo_core::daemon::connect_gui_or_fallback(false)),
        };
        match daemon_or_local {
            Ok(backend) => {
                let gui = GuiState::new(backend.profile(), backend.config());
                (backend, gui)
            }
            Err(err) => {
                eprintln!("clustivo failed to initialize backend ({err}), falling back to --demo");
                let mock = MockCoreBackend::new();
                let gui = preview::hydrate_gui_from_mock(&mock);
                (Arc::new(mock), gui)
            }
        }
    } else {
        match RealCoreBackend::new() {
            Ok(b) => {
                b.apply_session_overrides(cli.kubeconfig.as_deref(), cli.read_only);
                let real = Arc::new(b);
                let dyn_backend: Arc<dyn CoreBackend> = Arc::clone(&real) as Arc<dyn CoreBackend>;
                real.set_web_server_backend(&dyn_backend);
                let gui = GuiState::new(real.profile(), real.config());
                (dyn_backend, gui)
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
    configure_platform_startup_env();
    let _startup_exe = clustivo_core::daemon::init_startup_exe();

    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    let cli = parse_cli_or_exit();
    apply_daemon_socket_override_before_runtime(&cli);
    let (frontend, stderr_only) = classify_cli_frontend(&cli, false);
    let resolved_paths = clustivo_platform::StandardPaths::resolve().ok();
    init_tracing(resolved_paths.as_ref(), frontend, stderr_only);
    handle_early_cli_modes(&cli);
    eprintln!(
        "clustivo requires the `rune-ui` feature to launch the desktop UI (or pass --daemon / daemon status|stop|restart / --web-server / --snapshot / --sanitize / --diff / --apply-staged-update)."
    );
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::{
        classify_cli_frontend, format_startup_session_banner, is_apply_staged_update_argv,
        merge_macos_login_path,
    };
    use clustivo_gui::cli::{CliArgs, DaemonSubcommand};

    #[test]
    fn macos_path_hydration_merges_login_homebrew_and_existing_without_duplicates() {
        let merged = merge_macos_login_path(
            Some("/Users/dev/.local/bin:/opt/homebrew/bin:/usr/bin"),
            Some("/usr/bin:/bin:/usr/sbin"),
        );
        assert_eq!(
            merged,
            "/Users/dev/.local/bin:/opt/homebrew/bin:/usr/bin:/usr/local/bin:/bin:/usr/sbin"
        );

        let fallback = merge_macos_login_path(None, Some("/usr/bin:/bin"));
        assert_eq!(fallback, "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin");
    }

    #[test]
    fn startup_session_banner_propagates_session_id_and_is_suppressed_from_entries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("clustivo.log");
        let banner = format_startup_session_banner("gui", "gui-42-abcdef", 1_750_000_000_000);
        let log_body = format!(
            "{banner}\n2025-06-15T17:21:00.000Z ERROR clustivo_k8s::watch: watch failed error_code=\"K8S_WATCH_403\"\n"
        );
        std::fs::write(&log_path, log_body).expect("write log");

        let parsed =
            clustivo_platform::diagnostics::read_recent_log_file_after(&log_path, None, 20);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].session_id.as_deref(), Some("gui-42-abcdef"));
        assert_eq!(
            parsed[0].app_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(parsed[0].error_code.as_deref(), Some("K8S_WATCH_403"));
    }

    #[test]
    fn scrubbing_log_writer_redacts_secrets_on_disk_t4_01() {
        use std::io::Write as _;

        use clustivo_platform::diagnostics::ScrubbingLogWriter;
        use tracing_subscriber::fmt::MakeWriter as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("clustivo.log");
        let file = std::fs::File::create(&log_path).expect("create log file");
        let writer = ScrubbingLogWriter::new(file);

        {
            let mut guard = writer.make_writer();
            writeln!(
                guard,
                "2026-04-12T10:00:00.000Z ERROR clustivo_k8s: auth failed Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.secretpayload.sig url=https://admin:s3cr3tpass@proxy.internal:8443/api"
            )
            .expect("write scrubbed log line");
            guard.flush().expect("flush scrubbed log line");
        }
        let _inner = writer.into_inner().expect("flush inner file");

        let on_disk = std::fs::read_to_string(&log_path).expect("read clustivo.log");
        assert!(
            !on_disk.contains("eyJhbGciOiJSUzI1NiJ9.secretpayload.sig"),
            "Bearer token must be scrubbed before touching disk: {on_disk}"
        );
        assert!(
            !on_disk.contains("s3cr3tpass"),
            "URL userinfo password must be scrubbed before touching disk: {on_disk}"
        );
        assert!(
            on_disk.contains("auth failed"),
            "non-secret diagnostic message must be preserved: {on_disk}"
        );
    }

    #[test]
    fn classify_cli_frontend_distinguishes_daemon_web_cli_and_gui() {
        assert_eq!(
            classify_cli_frontend(
                &CliArgs {
                    run_daemon: true,
                    ..Default::default()
                },
                true,
            ),
            ("daemon", false)
        );
        assert_eq!(
            classify_cli_frontend(
                &CliArgs {
                    web_server: true,
                    ..Default::default()
                },
                true,
            ),
            ("web", false)
        );
        assert_eq!(
            classify_cli_frontend(
                &CliArgs {
                    daemon_subcommand: Some(DaemonSubcommand::Status),
                    ..Default::default()
                },
                true,
            ),
            ("cli", true)
        );
        assert_eq!(
            classify_cli_frontend(
                &CliArgs {
                    apply_staged_update: true,
                    ..Default::default()
                },
                true,
            ),
            ("trampoline", false)
        );
        assert!(is_apply_staged_update_argv([
            "clustivo-trampoline",
            "--apply-staged-update",
            "--manifest",
            "/tmp/update_handoff.json"
        ]));
        assert!(!is_apply_staged_update_argv([
            "clustivo",
            "--post-update-handoff"
        ]));
        assert_eq!(
            classify_cli_frontend(&CliArgs::default(), true),
            ("gui", false)
        );
        assert_eq!(
            classify_cli_frontend(&CliArgs::default(), false),
            ("cli", true)
        );
    }
}
