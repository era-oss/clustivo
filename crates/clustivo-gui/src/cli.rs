//! CLI argument parser, F-17 auto-updater trampoline & post-update boot verification,
//! and F-16.5 Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`).
//!
//! Compiles cleanly both with `rune-ui` enabled and with `--no-default-features`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clustivo_core::daemon::{
    DaemonClientConfig, DaemonEndpoint, DaemonServer, DaemonServerConfig, DaemonUpdatePrepOutcome,
    connect_cli_or_fallback_with_paths, connect_existing, connect_or_spawn,
    prepare_daemon_for_self_update_endpoint, resolve_daemon_endpoint,
};
use clustivo_core::{
    CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, RealCoreBackend, StaticMcpDataSource,
    WebConsoleServer, serve_mcp_stdio_sync, validate_web_server_config,
};
use clustivo_platform::updater::trampoline::{
    cleanup_stale_update_artifacts, confirm_post_update_boot, handoff_manifest_path,
    read_handoff_manifest, run_staged_update_trampoline,
};
use clustivo_platform::{StandardPaths, write_export_file_atomic};
use clustivo_types::{
    AppError, ClusterId, CoreCommand, CoreEvent, DaemonClientKind, DaemonStatusInfo, ErrorKind,
    Language, RedactedSecret, ResourceCategory, ResourceKindRef, ResourceRecord, RollbackState,
    ThemeKind, WebAuthMode, WebServerConfig,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Filename inside `state_dir` recording the `updated_at_ms` of the last acknowledged rollback.
const ROLLBACK_ACK_FILENAME: &str = "update_rollback_ack.txt";

/// Default per-kind timeout waiting for initial `ResourceBatch { is_reset: true }` in `--snapshot`.
const SNAPSHOT_KIND_TIMEOUT: Duration = Duration::from_secs(30);

/// Positional `clustivo daemon <subcommand>` actions (`F-19`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonSubcommand {
    Status,
    Stop,
    Restart,
}

/// Parsed command-line options for the `clustivo` binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CliArgs {
    pub show_help: bool,
    pub show_version: bool,
    pub apply_staged_update: bool,
    pub manifest: Option<PathBuf>,
    pub post_update_handoff: bool,
    pub snapshot_out: Option<PathBuf>,
    pub sanitize_out: Option<PathBuf>,
    pub diff_files: Option<(PathBuf, PathBuf)>,
    pub diff_out: Option<PathBuf>,
    pub demo: bool,
    pub kubeconfig: Option<PathBuf>,
    pub context: Option<String>,
    pub theme: Option<ThemeKind>,
    pub lang: Option<Language>,
    pub read_only: bool,
    pub screenshot: Option<(String, PathBuf)>,
    // F-19 User-Space Daemon CLI flags & subcommands
    pub run_daemon: bool,
    pub daemon_socket: Option<PathBuf>,
    pub daemon_idle_timeout: Option<u64>,
    pub no_daemon: bool,
    pub daemon_subcommand: Option<DaemonSubcommand>,
    pub force: bool,
    pub json_output: bool,
    // F-23.2 Self-Hosted Multi-Tenant Web Server CLI flags
    pub web_server: bool,
    pub web_bind: Option<String>,
    pub web_allow_remote: bool,
    pub web_auth_token_env: Option<String>,
    pub web_oidc_header: Option<String>,
    pub web_oidc_groups_header: Option<String>,
    pub web_oidc_token_header: Option<String>,
    pub web_trusted_proxy_cidrs: Vec<String>,
    pub web_public_hosts: Vec<String>,
    pub web_tls_cert: Option<PathBuf>,
    pub web_tls_key: Option<PathBuf>,
    pub web_read_only: bool,
    pub web_allow_mutations: bool,
    // Read-Only MCP JSON-RPC 2.0 stdio transport (`clustivo --mcp-stdio`)
    pub mcp_stdio: bool,
}

impl CliArgs {
    /// Human-readable CLI usage summary for `--help` and argument parse errors.
    #[must_use]
    pub const fn usage() -> &'static str {
        "Usage: clustivo [OPTIONS] [daemon <status|stop|restart>]\n\
\n\
Subcommands:\n\
  daemon status                       Query running background daemon status\n\
  daemon stop                         Stop running background daemon\n\
  daemon restart                      Restart background daemon\n\
\n\
Options:\n\
  -h, --help                          Print this help message and exit\n\
  -V, --version                       Print version and exit\n\
      --demo                          Launch or run CLI commands against built-in mock clusters\n\
      --read-only, --readonly         Enable global Read-Only lock\n\
      --kubeconfig <PATH>             Use explicit kubeconfig file (fails closed if missing)\n\
      --context <NAME>                Select target Kubernetes context\n\
      --theme <THEME>                 UI theme: dark|adaptive, light|studio-light, high-contrast|aaa, k9s-dense|k9s\n\
      --lang <LANG>                   UI language: en, vi\n\
      --snapshot <OUT.JSON>           Headless cluster snapshot export\n\
      --sanitize <OUT.JSON|.SARIF>    Headless Popeye sanitizer export (JSON or SARIF 2.1.0)\n\
      --diff <LEFT.YAML> <RIGHT.YAML> Semantic unified YAML diff (volatile fields stripped)\n\
  -o, --output <PATH>                 Output path for --diff\n\
      --screenshot <SCENE> <OUT.PNG>  Pure-CPU headless preview scene PNG export\n\
      --daemon                        Run F-19 User-Space Daemon in the foreground\n\
      --daemon-socket <PATH>          Override daemon Unix socket or Windows named pipe path\n\
      --idle-timeout <SECS>           Optional idle auto-exit timeout for --daemon\n\
      --no-daemon                     Bypass background daemon and run standalone in-process\n\
      --force                         Force-stop active sessions on `daemon stop|restart`\n\
      --json                          Emit machine-readable JSON on `daemon status|stop|restart`\n\
      --web-server                    Run F-23.2 self-hosted multi-tenant web console\n\
      --bind <HOST:PORT>              Web server listen address (default: 127.0.0.1:8787)\n\
      --allow-remote                  Allow non-loopback --bind (requires explicit auth)\n\
      --web-auth-token-env <ENV>      Env var holding Bearer token for --web-server\n\
      --web-oidc-header <HEADER>      Reverse-proxy OIDC user identity header\n\
      --web-oidc-groups-header <H>    Reverse-proxy OIDC groups header\n\
      --web-oidc-token-header <H>     Reverse-proxy OIDC bearer/ID token header\n\
      --web-trusted-proxy-cidr <CIDR> Trusted reverse-proxy CIDR for OIDC headers (repeatable)\n\
      --web-public-host <HOST>        Allowed Host header value behind proxy/remote bind (repeatable)\n\
      --web-tls-cert <PATH>           PEM certificate chain path for native TLS\n\
      --web-tls-key <PATH>            PEM private key path for native TLS\n\
      --web-read-only                 Enforce read-only web console mode (default)\n\
      --web-allow-mutations           Allow explicit cluster mutations through web console\n\
      --mcp-stdio                     Run read-only MCP JSON-RPC 2.0 server over stdio\n\
      --apply-staged-update           Run F-17 staged-update trampoline (requires --manifest)\n\
      --manifest <PATH>               Handoff manifest path for --apply-staged-update\n\
      --post-update-handoff           Extend single-instance lock retry window after update"
    }

    /// Parses CLI arguments from `std::env::args().skip(1)`.
    pub fn parse_env() -> Result<Self, String> {
        Self::parse_from(std::env::args().skip(1))
    }

    /// Parses CLI arguments from any iterator (used directly in unit tests).
    /// Rejects unknown flags, missing flag values, and invalid `--theme`/`--lang` values.
    pub fn parse_from<I, S>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        let mut args = iter.into_iter();

        let next_value = |args: &mut I::IntoIter, flag: &str| -> Result<String, String> {
            args.next()
                .map(|v| v.as_ref().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        while let Some(raw) = args.next() {
            let arg = raw.as_ref();
            match arg {
                "--help" | "-h" => parsed.show_help = true,
                "--version" | "-V" => parsed.show_version = true,
                "--apply-staged-update" => parsed.apply_staged_update = true,
                "--manifest" => {
                    parsed.manifest = Some(PathBuf::from(next_value(&mut args, "--manifest")?));
                }
                "--post-update-handoff" => parsed.post_update_handoff = true,
                "--snapshot" => {
                    parsed.snapshot_out = Some(PathBuf::from(next_value(&mut args, "--snapshot")?));
                }
                "--sanitize" => {
                    parsed.sanitize_out = Some(PathBuf::from(next_value(&mut args, "--sanitize")?));
                }
                "--diff" => {
                    let a = next_value(&mut args, "--diff <left.yaml>")?;
                    let b = next_value(&mut args, "--diff <right.yaml>")?;
                    parsed.diff_files = Some((PathBuf::from(a), PathBuf::from(b)));
                }
                "--output" | "-o" => {
                    parsed.diff_out = Some(PathBuf::from(next_value(&mut args, arg)?));
                }
                "--demo" => parsed.demo = true,
                "--read-only" | "--readonly" => parsed.read_only = true,
                "--kubeconfig" => {
                    parsed.kubeconfig = Some(PathBuf::from(next_value(&mut args, "--kubeconfig")?));
                }
                "--context" => {
                    parsed.context = Some(next_value(&mut args, "--context")?);
                }
                "--theme" => {
                    let t = next_value(&mut args, "--theme")?;
                    parsed.theme = match t.to_ascii_lowercase().as_str() {
                        "dark" | "adaptive" => Some(ThemeKind::Adaptive),
                        "light" | "studio-light" => Some(ThemeKind::StudioLight),
                        "high-contrast" | "aaa" => Some(ThemeKind::HighContrast),
                        "k9s-dense" | "k9s" => Some(ThemeKind::K9sDense),
                        _ => {
                            return Err(format!(
                                "invalid value `{t}` for --theme (expected: dark, light, high-contrast, k9s-dense)"
                            ));
                        }
                    };
                }
                "--lang" => {
                    let l = next_value(&mut args, "--lang")?;
                    parsed.lang = match l.to_ascii_lowercase().as_str() {
                        "en" => Some(Language::En),
                        "vi" => Some(Language::Vi),
                        _ => {
                            return Err(format!(
                                "invalid value `{l}` for --lang (expected: en, vi)"
                            ));
                        }
                    };
                }
                "--screenshot" => {
                    let scene = next_value(&mut args, "--screenshot <scene>")?;
                    let out = next_value(&mut args, "--screenshot <out.png>")?;
                    parsed.screenshot = Some((scene, PathBuf::from(out)));
                }
                "--daemon" => parsed.run_daemon = true,
                "--daemon-socket" => {
                    parsed.daemon_socket =
                        Some(PathBuf::from(next_value(&mut args, "--daemon-socket")?));
                }
                "--idle-timeout" => {
                    let raw_secs = next_value(&mut args, "--idle-timeout")?;
                    let secs = raw_secs.parse::<u64>().map_err(|_| {
                        format!(
                            "invalid value `{raw_secs}` for --idle-timeout (expected non-negative integer seconds)"
                        )
                    })?;
                    parsed.daemon_idle_timeout = Some(secs);
                }
                "--no-daemon" => parsed.no_daemon = true,
                "--force" => parsed.force = true,
                "--json" => parsed.json_output = true,
                "daemon" => {
                    if parsed.daemon_subcommand.is_some() {
                        return Err("duplicate `daemon` subcommand".to_owned());
                    }
                    let action = next_value(&mut args, "daemon <status|stop|restart>")?;
                    parsed.daemon_subcommand = match action.as_str() {
                        "status" => Some(DaemonSubcommand::Status),
                        "stop" => Some(DaemonSubcommand::Stop),
                        "restart" => Some(DaemonSubcommand::Restart),
                        other => {
                            return Err(format!(
                                "unknown daemon subcommand `{other}` (expected: status, stop, restart)"
                            ));
                        }
                    };
                }
                "--web-server" => parsed.web_server = true,
                "--bind" => {
                    parsed.web_bind = Some(next_value(&mut args, "--bind")?);
                }
                "--allow-remote" => parsed.web_allow_remote = true,
                "--web-auth-token-env" => {
                    parsed.web_auth_token_env =
                        Some(next_value(&mut args, "--web-auth-token-env")?);
                }
                "--web-oidc-header" => {
                    parsed.web_oidc_header = Some(next_value(&mut args, "--web-oidc-header")?);
                }
                "--web-oidc-groups-header" => {
                    parsed.web_oidc_groups_header =
                        Some(next_value(&mut args, "--web-oidc-groups-header")?);
                }
                "--web-oidc-token-header" => {
                    parsed.web_oidc_token_header =
                        Some(next_value(&mut args, "--web-oidc-token-header")?);
                }
                "--web-trusted-proxy-cidr" => {
                    parsed
                        .web_trusted_proxy_cidrs
                        .push(next_value(&mut args, "--web-trusted-proxy-cidr")?);
                }
                "--web-public-host" => {
                    parsed
                        .web_public_hosts
                        .push(next_value(&mut args, "--web-public-host")?);
                }
                "--web-tls-cert" => {
                    parsed.web_tls_cert =
                        Some(PathBuf::from(next_value(&mut args, "--web-tls-cert")?));
                }
                "--web-tls-key" => {
                    parsed.web_tls_key =
                        Some(PathBuf::from(next_value(&mut args, "--web-tls-key")?));
                }
                "--web-read-only" => parsed.web_read_only = true,
                "--web-allow-mutations" => parsed.web_allow_mutations = true,
                "--mcp-stdio" => parsed.mcp_stdio = true,
                other => {
                    return Err(format!("unknown argument `{other}`"));
                }
            }
        }

        Ok(parsed)
    }

    /// Returns `true` when any headless CLI companion flag (`--snapshot`, `--sanitize`, `--diff`)
    /// is present.
    #[must_use]
    pub fn has_headless_cli_command(&self) -> bool {
        self.snapshot_out.is_some() || self.sanitize_out.is_some() || self.diff_files.is_some()
    }
}

/// Validates an explicitly passed `--kubeconfig <path>` so missing paths fail closed instead
/// of silently falling back to mock demo data (`GUI-02`).
pub fn validate_explicit_kubeconfig(cli: &CliArgs) -> Result<(), AppError> {
    if !cli.demo
        && let Some(path) = cli.kubeconfig.as_deref()
        && !path.exists()
    {
        return Err(AppError::not_found(format!(
            "kubeconfig file not found: `{}` (pass --demo to run with mock cluster data)",
            path.display()
        )));
    }
    Ok(())
}

/// Outcome detected during startup post-update verification (`F-17`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupUpdateOutcome {
    /// Set when the running binary just confirmed an `AppliedUnverified -> Confirmed` boot.
    pub confirmed_version: Option<String>,
    /// Set once when the trampoline rolled back a failed update (`target_version`, `reason`).
    pub rollback_notice: Option<(String, String)>,
    /// Number of stale update backup/staging artifacts pruned.
    pub cleaned_artifacts: usize,
}

/// Appends a single timestamped diagnostic line to an update trampoline log file (`0o600` on Unix)
/// so failures inside detached `--apply-staged-update` runs (where `stderr` is `/dev/null`) remain
/// inspectable after exit.
pub fn append_update_trampoline_log(log_path: &Path, message: &str) {
    let scrubbed = clustivo_core::redact_diagnostic_text(message, true).0;
    let fake_manifest_in_same_dir = log_path
        .parent()
        .map(|d| d.join("update_handoff.json"))
        .unwrap_or_else(|| log_path.to_path_buf());
    clustivo_platform::updater::trampoline::append_trampoline_log(
        &fake_manifest_in_same_dir,
        &scrubbed,
    );
}

/// Checks `state_dir/update_handoff.json` on startup, confirms healthy post-update boot,
/// surfaces any unacknowledged crash-rollback once, and cleans stale update artifacts.
pub fn process_post_update_startup(
    paths: &StandardPaths,
    current_exe: Option<&Path>,
) -> StartupUpdateOutcome {
    let mut outcome = StartupUpdateOutcome::default();
    let mpath = handoff_manifest_path(&paths.state_dir);
    let log_path = paths.state_dir.join("update-trampoline.log");

    if let Ok(Some(before)) = read_handoff_manifest(&mpath) {
        match before.state {
            RollbackState::AppliedUnverified => {
                if let Ok(Some(confirmed)) = confirm_post_update_boot(&paths.state_dir)
                    && confirmed.state == RollbackState::Confirmed
                {
                    append_update_trampoline_log(
                        &log_path,
                        &format!(
                            "post-update boot confirmed for v{} (exe={})",
                            confirmed.target_version,
                            current_exe
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "<unknown>".to_owned())
                        ),
                    );
                    outcome.confirmed_version = Some(confirmed.target_version);
                }
            }
            RollbackState::RolledBack => {
                let ack_path = paths.state_dir.join(ROLLBACK_ACK_FILENAME);
                let stamp = before.updated_at_ms.to_string();
                let already_acked = std::fs::read_to_string(&ack_path)
                    .ok()
                    .is_some_and(|s| s.trim() == stamp);
                if !already_acked {
                    if let Err(err) = write_export_file_atomic(&ack_path, stamp.as_bytes()) {
                        eprintln!(
                            "clustivo warning: failed to persist update rollback acknowledgement `{}`: {err}",
                            ack_path.display()
                        );
                    }
                    let reason = before
                        .failure_reason
                        .unwrap_or_else(|| "unexpected non-zero exit during boot".to_owned());
                    append_update_trampoline_log(
                        &log_path,
                        &format!(
                            "post-update startup observed RolledBack for v{}: {reason}",
                            before.target_version
                        ),
                    );
                    outcome.rollback_notice = Some((before.target_version, reason));
                }
            }
            RollbackState::PendingSwap => {
                if let Some(reason) = before.failure_reason.filter(|r| !r.trim().is_empty()) {
                    let ack_path = paths.state_dir.join(ROLLBACK_ACK_FILENAME);
                    let stamp = before.updated_at_ms.to_string();
                    let already_acked = std::fs::read_to_string(&ack_path)
                        .ok()
                        .is_some_and(|s| s.trim() == stamp);
                    if !already_acked {
                        if let Err(err) = write_export_file_atomic(&ack_path, stamp.as_bytes()) {
                            eprintln!(
                                "clustivo warning: failed to persist update failure acknowledgement `{}`: {err}",
                                ack_path.display()
                            );
                        }
                        append_update_trampoline_log(
                            &log_path,
                            &format!(
                                "post-update startup observed failed PendingSwap for v{}: {reason}",
                                before.target_version
                            ),
                        );
                        outcome.rollback_notice = Some((before.target_version, reason));
                    }
                }
            }
            RollbackState::Confirmed => {}
        }
    }

    outcome.cleaned_artifacts = cleanup_stale_update_artifacts(paths, current_exe);
    outcome
}

/// Executes the pure-Rust staged-update trampoline directly from `--manifest <path>`, recording
/// start, completion, and error details into `<manifest_dir>/update-trampoline.log`.
pub fn run_trampoline_from_manifest(manifest_path: &Path) -> Result<String, AppError> {
    let log_path = manifest_path
        .parent()
        .map(|dir| dir.join("update-trampoline.log"))
        .or_else(|| {
            StandardPaths::resolve()
                .ok()
                .map(|p| p.state_dir.join("update-trampoline.log"))
        });
    if let Some(ref lp) = log_path {
        append_update_trampoline_log(
            lp,
            &format!(
                "trampoline started pid={} version={} manifest={}",
                std::process::id(),
                env!("CARGO_PKG_VERSION"),
                manifest_path.display()
            ),
        );
    }
    match run_staged_update_trampoline(manifest_path) {
        Ok(outcome) => {
            let msg = format!(
                "Trampoline completed in state {:?}: {}",
                outcome.state, outcome.detail
            );
            if let Some(ref lp) = log_path {
                append_update_trampoline_log(lp, &msg);
            }
            Ok(msg)
        }
        Err(err) => {
            if let Some(ref lp) = log_path {
                append_update_trampoline_log(lp, &format!("trampoline FAILED: {err}"));
            }
            Err(err)
        }
    }
}

/// Checks whether any kubeconfig file exists on disk across `$KUBECONFIG` and `~/.kube/`.
#[must_use]
pub fn has_available_kubeconfig(cli_path: Option<&PathBuf>) -> bool {
    if let Some(p) = cli_path {
        return p.exists();
    }
    if let Ok(env_kc) = std::env::var("KUBECONFIG")
        && !env_kc.trim().is_empty()
        && clustivo_platform::process::split_kubeconfig_env(&env_kc)
            .into_iter()
            .any(|p| p.exists())
    {
        return true;
    }
    clustivo_platform::paths::resolve_os_home_dir()
        .map(|h| h.join(".kube"))
        .is_some_and(|kube_dir| {
            if kube_dir.join("config").is_file() {
                return true;
            }
            std::fs::read_dir(&kube_dir).is_ok_and(|entries| {
                entries.flatten().any(|entry| {
                    let p = entry.path();
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    p.is_file()
                        && !name_str.starts_with('.')
                        && !name_str.ends_with(".bak")
                        && !name_str.ends_with(".swp")
                        && !name_str.ends_with('~')
                        && !matches!(
                            name_str.to_ascii_lowercase().as_str(),
                            "kubectx" | "kubens" | "known_hosts" | "readme" | "license"
                        )
                })
            })
        })
}

/// Strips noisy Kubernetes volatile metadata lines (`uid`, `resourceVersion`, `generation`,
/// `creationTimestamp`, and `managedFields:` block) from a YAML manifest before diffing.
#[must_use]
pub fn strip_volatile_yaml_lines(raw: &str) -> String {
    let mut out = Vec::new();
    let mut skipping_indent: Option<usize> = None;

    for line in raw.lines() {
        let trimmed = line.trim_start();
        let indent = line.len().saturating_sub(trimmed.len());

        if let Some(skip_indent) = skipping_indent {
            if !trimmed.is_empty() && indent <= skip_indent {
                skipping_indent = None;
            } else {
                continue;
            }
        }

        if trimmed.starts_with("managedFields:") {
            skipping_indent = Some(indent);
            continue;
        }
        if trimmed.starts_with("uid:")
            || trimmed.starts_with("resourceVersion:")
            || trimmed.starts_with("creationTimestamp:")
            || trimmed.starts_with("generation:")
            || trimmed.starts_with("selfLink:")
        {
            continue;
        }
        out.push(line);
    }

    out.join("\n")
}

/// Computes a deterministic unified diff between two YAML strings (after volatile stripping).
#[must_use]
pub fn compute_unified_yaml_diff(
    left_label: &str,
    right_label: &str,
    left_raw: &str,
    right_raw: &str,
) -> (bool, String) {
    let left_clean = strip_volatile_yaml_lines(left_raw);
    let right_clean = strip_volatile_yaml_lines(right_raw);
    if left_clean == right_clean {
        return (false, String::new());
    }

    let left_lines: Vec<&str> = left_clean.lines().collect();
    let right_lines: Vec<&str> = right_clean.lines().collect();

    // Classic LCS table (bounded cleanly for YAML manifests)
    let m = left_lines.len();
    let n = right_lines.len();
    let mut out = format!("--- {left_label}\n+++ {right_label}\n");

    if m * n <= 2_000_000 {
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if left_lines[i] == right_lines[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        out.push_str(&format!("@@ -1,{m} +1,{n} @@\n"));
        let (mut i, mut j) = (0, 0);
        while i < m && j < n {
            if left_lines[i] == right_lines[j] {
                out.push(' ');
                out.push_str(left_lines[i]);
                out.push('\n');
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push('-');
                out.push_str(left_lines[i]);
                out.push('\n');
                i += 1;
            } else {
                out.push('+');
                out.push_str(right_lines[j]);
                out.push('\n');
                j += 1;
            }
        }
        while i < m {
            out.push('-');
            out.push_str(left_lines[i]);
            out.push('\n');
            i += 1;
        }
        while j < n {
            out.push('+');
            out.push_str(right_lines[j]);
            out.push('\n');
            j += 1;
        }
    } else {
        out.push_str(&format!("@@ -1,{m} +1,{n} @@\n"));
        for l in left_lines {
            out.push('-');
            out.push_str(l);
            out.push('\n');
        }
        for r in right_lines {
            out.push('+');
            out.push_str(r);
            out.push('\n');
        }
    }

    (true, out)
}

/// Runs headless `--diff <file_a.yaml> <file_b.yaml>` (and writes atomically if `out_path` is set).
/// Returns `(has_differences, diff_text)`.
pub fn run_headless_diff(
    left_path: &Path,
    right_path: &Path,
    out_path: Option<&Path>,
) -> Result<(bool, String), AppError> {
    let left_raw = std::fs::read_to_string(left_path).map_err(|e| {
        AppError::not_found(format!("failed reading `{}`: {e}", left_path.display()))
    })?;
    let right_raw = std::fs::read_to_string(right_path).map_err(|e| {
        AppError::not_found(format!("failed reading `{}`: {e}", right_path.display()))
    })?;

    let (changed, diff_text) = compute_unified_yaml_diff(
        &left_path.display().to_string(),
        &right_path.display().to_string(),
        &left_raw,
        &right_raw,
    );

    if let Some(target) = out_path {
        write_export_file_atomic(target, diff_text.as_bytes())?;
    }

    Ok((changed, diff_text))
}

/// Resolves the daemon IPC endpoint honoring `--daemon-socket <PATH>` when provided,
/// or delegating to [`resolve_daemon_endpoint`] (`F-19`).
pub fn resolve_cli_daemon_endpoint(
    cli: &CliArgs,
    paths: &StandardPaths,
) -> Result<DaemonEndpoint, AppError> {
    if let Some(socket) = cli.daemon_socket.as_deref() {
        let raw = socket.to_string_lossy();
        return DaemonEndpoint::from_override(raw.as_ref());
    }
    resolve_daemon_endpoint(paths)
}

/// Runs the F-19 User-Space Daemon in the foreground (`clustivo --daemon`) on a multi-threaded
/// Tokio runtime until graceful shutdown, signal (`Ctrl+C`/`SIGTERM`), or optional idle timeout.
pub fn run_daemon_foreground(cli: &CliArgs) -> Result<(), AppError> {
    let paths = StandardPaths::resolve()?;
    let endpoint = resolve_cli_daemon_endpoint(cli, &paths)?;
    let pid_path = paths.daemon_pid_path();
    let idle_timeout_secs = cli.daemon_idle_timeout;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::internal(format!("failed starting daemon runtime: {e}")))?;

    rt.block_on(async move {
        let backend = Arc::new(RealCoreBackend::new_for_daemon()?);
        let dyn_backend: Arc<dyn CoreBackend> = Arc::clone(&backend) as Arc<dyn CoreBackend>;
        backend.set_web_server_backend(&dyn_backend);

        let config = DaemonServerConfig::new(endpoint)
            .with_pid_path(pid_path)
            .with_idle_timeout_secs(idle_timeout_secs);
        let server = DaemonServer::bind(config, backend).await?;
        server.serve().await
    })
}

fn format_daemon_status_human(status: &DaemonStatusInfo) -> String {
    let pid_str = status
        .pid
        .map_or_else(|| "unknown".to_owned(), |p| p.to_string());
    format!(
        "Status:           running\n\
PID:              {pid_str}\n\
Version:          {} (protocol v{})\n\
Endpoint:         {}\n\
Uptime:           {}s\n\
Clients:          {}\n\
Clusters:         {}\n\
Port Forwards:    {}\n\
SSH Tunnels:      {}\n\
Local MCP:        {}\n\
Keep-Alive:       {}",
        status.app_version,
        status.protocol_version,
        status.endpoint,
        status.uptime_secs,
        status.connected_clients,
        status.connected_clusters,
        status.active_port_forwards,
        status.active_ssh_tunnels,
        if status.mcp_running {
            "running"
        } else {
            "stopped"
        },
        if status.keep_alive_on_gui_close {
            "enabled"
        } else {
            "disabled"
        },
    )
}

/// Executes `clustivo daemon status|stop|restart` (`F-19`), returning `(exit_code, output)`.
///
/// For `Status`: returns exit code `0` when running, `3` when stopped in human mode, or `0`
/// with `{"running":false,...}` when `--json` is passed.
pub fn run_daemon_subcommand(
    cli: &CliArgs,
    sub: DaemonSubcommand,
) -> Result<(i32, String), AppError> {
    let paths = StandardPaths::resolve()?;
    let endpoint = resolve_cli_daemon_endpoint(cli, &paths)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::internal(format!("failed starting daemon CLI runtime: {e}")))?;

    rt.block_on(async move {
        match sub {
            DaemonSubcommand::Status => {
                match tokio::time::timeout(
                    Duration::from_secs(3),
                    connect_existing(&endpoint, DaemonClientKind::Cli),
                )
                .await
                {
                    Ok(Ok(client)) => {
                        let status = match client.daemon_control() {
                            Some(ctrl) => ctrl.daemon_status().await?,
                            None => DaemonStatusInfo {
                                running: true,
                                endpoint: endpoint.to_string(),
                                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                                ..Default::default()
                            },
                        };
                        client.shutdown().await;
                        if cli.json_output {
                            let json = serde_json::to_string_pretty(&status)?;
                            Ok((0, json))
                        } else {
                            Ok((0, format_daemon_status_human(&status)))
                        }
                    }
                    _ => {
                        let stopped = DaemonStatusInfo {
                            running: false,
                            endpoint: endpoint.to_string(),
                            app_version: env!("CARGO_PKG_VERSION").to_owned(),
                            ..Default::default()
                        };
                        if cli.json_output {
                            let json = serde_json::to_string_pretty(&stopped)?;
                            Ok((0, json))
                        } else {
                            Ok((3, format!("Daemon is stopped (endpoint: {endpoint})")))
                        }
                    }
                }
            }
            DaemonSubcommand::Stop => {
                let outcome = prepare_daemon_for_self_update_endpoint(&endpoint, cli.force).await?;
                let output = if cli.json_output {
                    match outcome {
                        DaemonUpdatePrepOutcome::NotRunning => {
                            serde_json::to_string_pretty(&serde_json::json!({
                                "stopped": false,
                                "status": "not_running",
                                "endpoint": endpoint.to_string(),
                            }))?
                        }
                        DaemonUpdatePrepOutcome::StoppedGracefully { pid } => {
                            serde_json::to_string_pretty(&serde_json::json!({
                                "stopped": true,
                                "forced": false,
                                "pid": pid,
                                "endpoint": endpoint.to_string(),
                            }))?
                        }
                        DaemonUpdatePrepOutcome::ForceStopped { pid } => {
                            serde_json::to_string_pretty(&serde_json::json!({
                                "stopped": true,
                                "forced": true,
                                "pid": pid,
                                "endpoint": endpoint.to_string(),
                            }))?
                        }
                    }
                } else {
                    match outcome {
                        DaemonUpdatePrepOutcome::NotRunning => {
                            format!("Daemon is not running (endpoint: {endpoint})")
                        }
                        DaemonUpdatePrepOutcome::StoppedGracefully { pid } => {
                            format!("Daemon stopped cleanly (PID {pid}, endpoint: {endpoint})")
                        }
                        DaemonUpdatePrepOutcome::ForceStopped { pid } => {
                            format!("Daemon force-stopped (PID {pid}, endpoint: {endpoint})")
                        }
                    }
                };
                Ok((0, output))
            }
            DaemonSubcommand::Restart => {
                let _prev = prepare_daemon_for_self_update_endpoint(&endpoint, cli.force).await?;
                let mut client_cfg =
                    DaemonClientConfig::for_paths(&paths, endpoint.clone(), DaemonClientKind::Cli);
                client_cfg.auto_spawn = true;
                client_cfg.idle_timeout_secs = cli.daemon_idle_timeout;
                let client = connect_or_spawn(client_cfg).await?;
                let status = match client.daemon_control() {
                    Some(ctrl) => ctrl.daemon_status().await?,
                    None => DaemonStatusInfo {
                        running: true,
                        endpoint: endpoint.to_string(),
                        app_version: env!("CARGO_PKG_VERSION").to_owned(),
                        ..Default::default()
                    },
                };
                client.shutdown().await;
                let output = if cli.json_output {
                    serde_json::to_string_pretty(&status)?
                } else {
                    let pid_str = status
                        .pid
                        .map_or_else(|| "unknown".to_owned(), |p| p.to_string());
                    format!(
                        "Daemon restarted (PID {pid_str}, endpoint: {})",
                        status.endpoint
                    )
                };
                Ok((0, output))
            }
        }
    })
}

fn build_web_server_config_with_env<F>(
    cli: &CliArgs,
    lookup_env: F,
) -> Result<WebServerConfig, AppError>
where
    F: Fn(&str) -> Option<String>,
{
    if cli.web_read_only && cli.web_allow_mutations {
        return Err(AppError::validation(
            "conflicting flags: cannot combine --web-read-only with --web-allow-mutations",
        ));
    }
    if cli.read_only && cli.web_allow_mutations {
        return Err(AppError::validation(
            "conflicting flags: cannot combine --read-only with --web-allow-mutations",
        ));
    }

    let mut cfg = WebServerConfig {
        enabled: true,
        bind_address: cli
            .web_bind
            .clone()
            .unwrap_or_else(|| "127.0.0.1:8787".to_owned()),
        allow_remote: cli.web_allow_remote,
        read_only: !cli.web_allow_mutations,
        ..WebServerConfig::default()
    };

    if let Some(env_name) = cli.web_auth_token_env.as_deref() {
        let token = lookup_env(env_name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                AppError::config(format!(
                    "environment variable `{env_name}` specified by --web-auth-token-env is unset or empty"
                ))
            })?;
        cfg.auth_token = Some(RedactedSecret::new(token));
    }

    cfg.oidc_user_header = cli.web_oidc_header.clone();
    cfg.oidc_groups_header = cli.web_oidc_groups_header.clone();
    cfg.oidc_token_header = cli.web_oidc_token_header.clone();

    let has_bearer = cfg.auth_token.is_some();
    let has_oidc = cfg
        .oidc_user_header
        .as_deref()
        .is_some_and(|h| !h.trim().is_empty());
    cfg.auth_mode = match (has_bearer, has_oidc) {
        (true, true) => WebAuthMode::BearerOrOidcProxy,
        (false, true) => WebAuthMode::OidcProxyHeader,
        _ => WebAuthMode::BearerToken,
    };

    if !cli.web_trusted_proxy_cidrs.is_empty() {
        cfg.trusted_proxy_cidrs = cli.web_trusted_proxy_cidrs.clone();
    }
    cfg.allowed_hosts = cli.web_public_hosts.clone();
    cfg.tls_cert_path = cli
        .web_tls_cert
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    cfg.tls_key_path = cli
        .web_tls_key
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    validate_web_server_config(&cfg)?;
    Ok(cfg)
}

/// Maps `--web-server` CLI options into a validated [`WebServerConfig`] (`F-23.2`).
pub fn build_web_server_config(cli: &CliArgs) -> Result<WebServerConfig, AppError> {
    build_web_server_config_with_env(cli, |name| std::env::var(name).ok())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                drop(ctrl_c.await);
            }
        }
    }
    #[cfg(not(unix))]
    {
        drop(tokio::signal::ctrl_c().await);
    }
}

/// Runs the F-23.2 Self-Hosted Multi-Tenant Web Console (`clustivo --web-server`) in the
/// foreground until `Ctrl+C` (or `SIGTERM` on Unix), cleanly shutting down server and backend.
pub fn run_web_server_foreground(cli: &CliArgs) -> Result<(), AppError> {
    let web_cfg = build_web_server_config(cli)?;
    validate_explicit_kubeconfig(cli)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::internal(format!("failed starting web server runtime: {e}")))?;

    rt.block_on(async move {
        let backend: Arc<dyn CoreBackend> = if cli.demo {
            Arc::new(MockCoreBackend::new())
        } else if !cli.no_daemon && cli.kubeconfig.is_none() && !cli.read_only {
            let paths = StandardPaths::resolve()?;
            // DR-50: Route uniformly through `connect_cli_or_fallback_with_paths` (which honors
            // `CLUSTIVO_DAEMON_SOCKET`, `cfg.daemon_enabled`, and `CLUSTIVO_NO_DAEMON`) and
            // enforce `web_cfg.read_only` on standalone fallback.
            let connected = connect_cli_or_fallback_with_paths(&paths, false, false).await?;
            if connected.daemon_control().is_some() || !web_cfg.read_only {
                connected
            } else {
                connected.shutdown().await;
                let real = RealCoreBackend::new()?;
                real.apply_session_overrides(None, true);
                Arc::new(real)
            }
        } else {
            let real = RealCoreBackend::new()?;
            real.apply_session_overrides(
                cli.kubeconfig.as_deref(),
                cli.read_only || web_cfg.read_only,
            );
            Arc::new(real)
        };

        let had_explicit_token = web_cfg.auth_token.is_some();
        let server = WebConsoleServer::new();
        let state = server.start(web_cfg, Arc::clone(&backend)).await?;

        let listen_url = state
            .listen_url
            .as_deref()
            .unwrap_or(state.bind_address.as_str());
        eprintln!(
            "Clustivo Web Console listening at {listen_url} (mode: {}, auth: {:?})",
            if state.read_only {
                "read-only"
            } else {
                "read-write"
            },
            state.auth_mode
        );
        if !had_explicit_token && let Some(generated_token) = server.active_auth_token() {
            eprintln!(
                "Session Bearer token (loopback only, not written to logs): {generated_token}"
            );
        }

        wait_for_shutdown_signal().await;

        let _ = server.stop_async().await;
        backend.shutdown().await;
        Ok(())
    })
}

fn ensure_headless_kubeconfig_present(
    cli: &CliArgs,
    kubeconfig_available: bool,
) -> Result<(), AppError> {
    validate_explicit_kubeconfig(cli)?;
    if !cli.demo && !kubeconfig_available {
        return Err(AppError::not_found(
            "no Kubernetes kubeconfig found for headless mode (pass --kubeconfig <PATH> or --demo to run against mock clusters)",
        ));
    }
    Ok(())
}

async fn build_headless_backend(cli: &CliArgs) -> Result<(Arc<dyn CoreBackend>, bool), AppError> {
    ensure_headless_kubeconfig_present(cli, has_available_kubeconfig(cli.kubeconfig.as_ref()))?;
    if cli.demo {
        return Ok((Arc::new(MockCoreBackend::new()), true));
    }
    if !cli.no_daemon && cli.kubeconfig.is_none() && !cli.read_only {
        let paths = StandardPaths::resolve()?;
        // DR-50: Route uniformly through `connect_cli_or_fallback_with_paths` (honoring
        // `CLUSTIVO_DAEMON_SOCKET`, `cfg.daemon_enabled`, and `CLUSTIVO_NO_DAEMON`), falling
        // through to a read-only standalone backend when no daemon is reachable.
        let backend = connect_cli_or_fallback_with_paths(&paths, false, false).await?;
        if backend.daemon_control().is_some() {
            return Ok((backend, false));
        }
        backend.shutdown().await;
    }
    let real = RealCoreBackend::new()?;
    real.apply_session_overrides(cli.kubeconfig.as_deref(), true);
    Ok((Arc::new(real), false))
}

async fn resolve_target_cluster(
    backend: &dyn CoreBackend,
    requested_context: Option<&str>,
    is_demo: bool,
) -> Result<ClusterId, AppError> {
    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    // Drain `rx` concurrently so backends emitting >128 events never deadlock on `tx.send().await` (`GUI-01`).
    let collector = tokio::spawn(async move {
        let mut catalog = Vec::new();
        while let Some(ev) = rx.recv().await {
            if let CoreEvent::CatalogUpdated(entries) = ev {
                catalog = entries;
            }
        }
        catalog
    });

    let exec_res = backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, cancel)
        .await;
    let catalog = collector
        .await
        .map_err(|e| AppError::internal(format!("catalog collector task failed: {e}")))?;
    exec_res?;

    if let Some(ctx) = requested_context {
        if let Some(hit) = catalog
            .iter()
            .find(|e| e.context_name == ctx || e.cluster_id.0 == ctx)
        {
            return Ok(hit.cluster_id.clone());
        }
        return Ok(ClusterId::from(ctx));
    }

    if let Some(cur) = catalog.iter().find(|e| e.is_current_context) {
        return Ok(cur.cluster_id.clone());
    }
    if let Some(first) = catalog.first() {
        return Ok(first.cluster_id.clone());
    }
    if is_demo {
        return Ok(ClusterId::from(PROD_CLUSTER_ID));
    }
    Err(AppError::not_found(
        "no Kubernetes cluster contexts found in kubeconfig (pass --demo or --kubeconfig)",
    ))
}

/// Runs headless `--snapshot <out.json>` against a live kubeconfig or `--demo`, writing structured
/// JSON atomically via [`write_export_file_atomic`].
pub async fn run_headless_snapshot_with_backend(
    backend: &dyn CoreBackend,
    cluster_id: ClusterId,
    out_path: &Path,
) -> Result<usize, AppError> {
    run_headless_snapshot_with_backend_timeout(backend, cluster_id, out_path, SNAPSHOT_KIND_TIMEOUT)
        .await
}

/// Runs headless `--snapshot <out.json>` with an explicit per-kind watch timeout.
///
/// Spawns a concurrent `rx` collector task so bounded `mpsc::channel` backpressure never
/// deadlocks, and cancels each per-kind child `CancellationToken` as soon as its initial
/// `CoreEvent::ResourceBatch { is_reset: true, .. }` arrives so live streaming watches terminate
/// immediately instead of hanging forever (`GUI-01`).
pub async fn run_headless_snapshot_with_backend_timeout(
    backend: &dyn CoreBackend,
    cluster_id: ClusterId,
    out_path: &Path,
    per_kind_timeout: Duration,
) -> Result<usize, AppError> {
    let (tx, mut rx) = mpsc::channel(512);
    let root_cancel = CancellationToken::new();
    let active_watch_cancels: Arc<Mutex<HashMap<String, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let collector_cancels = Arc::clone(&active_watch_cancels);

    let collector = tokio::spawn(async move {
        let mut version: Option<String> = None;
        let mut namespaces: Vec<String> = Vec::new();
        let mut control_plane = None;
        let mut resources: BTreeMap<String, Vec<ResourceRecord>> = BTreeMap::new();

        while let Some(ev) = rx.recv().await {
            match ev {
                CoreEvent::ClusterStateChanged {
                    version: Some(v), ..
                } => version = Some(v),
                CoreEvent::NamespacesUpdated { namespaces: ns, .. } => namespaces = ns,
                CoreEvent::ControlPlaneUpdated { health, .. } => control_plane = Some(health),
                CoreEvent::ResourceBatch {
                    kind,
                    is_reset,
                    upserts,
                    ..
                } => {
                    let canonical = kind.canonical_key();
                    let entry = resources.entry(canonical.clone()).or_default();
                    if is_reset {
                        *entry = upserts;
                        if let Ok(mut map) = collector_cancels.lock()
                            && let Some(tok) = map.remove(&canonical)
                        {
                            tok.cancel();
                        }
                    } else {
                        entry.extend(upserts);
                    }
                }
                _ => {}
            }
        }

        (version, namespaces, control_plane, resources)
    });

    let init_cmds = [
        CoreCommand::ConnectCluster {
            cluster_id: cluster_id.clone(),
        },
        CoreCommand::ProbeControlPlane {
            cluster_id: cluster_id.clone(),
        },
    ];
    for cmd in init_cmds {
        if let Err(err) = backend.execute(cmd, tx.clone(), root_cancel.clone()).await {
            drop(tx);
            drop(collector.await);
            return Err(err);
        }
    }

    let watch_kinds = [
        ResourceKindRef::node(),
        ResourceKindRef::deployment(),
        ResourceKindRef::pod(),
        ResourceKindRef::service(),
    ];
    for kind in watch_kinds {
        let canonical = kind.canonical_key();
        let kind_cancel = root_cancel.child_token();
        if let Ok(mut map) = active_watch_cancels.lock() {
            map.insert(canonical.clone(), kind_cancel.clone());
        }

        let cmd = CoreCommand::WatchResourceKind {
            cluster_ids: vec![cluster_id.clone()],
            kind,
            namespace: None,
            namespaces: Vec::new(),
        };
        let timed = tokio::time::timeout(
            per_kind_timeout,
            backend.execute(cmd, tx.clone(), kind_cancel.clone()),
        )
        .await;

        if let Ok(mut map) = active_watch_cancels.lock() {
            map.remove(&canonical);
        }

        match timed {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if !kind_cancel.is_cancelled() {
                    drop(tx);
                    drop(collector.await);
                    return Err(err);
                }
            }
            Err(_elapsed) => {
                kind_cancel.cancel();
            }
        }
    }

    drop(tx);
    let (version, namespaces, control_plane, resources) = collector
        .await
        .map_err(|e| AppError::internal(format!("snapshot collector task failed: {e}")))?;

    let total_resources: usize = resources.values().map(Vec::len).sum();
    let payload = serde_json::json!({
        "schema": "clustivo.snapshot.v1",
        "cluster_id": cluster_id.0,
        "server_version": version,
        "namespaces": namespaces,
        "control_plane": control_plane,
        "total_resources": total_resources,
        "resources_by_kind": resources,
    });
    let bytes = serde_json::to_vec_pretty(&payload)?;
    write_export_file_atomic(out_path, &bytes)?;
    Ok(total_resources)
}

fn sanitizer_watch_kinds() -> Vec<ResourceKindRef> {
    let mk = |group: &str,
              version: &str,
              kind: &str,
              plural: &str,
              namespaced: bool,
              category: ResourceCategory| ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: Vec::new(),
        category,
    };
    vec![
        ResourceKindRef::node(),
        ResourceKindRef::pod(),
        ResourceKindRef::deployment(),
        mk(
            "apps",
            "v1",
            "StatefulSet",
            "statefulsets",
            true,
            ResourceCategory::Workloads,
        ),
        mk(
            "apps",
            "v1",
            "DaemonSet",
            "daemonsets",
            true,
            ResourceCategory::Workloads,
        ),
        mk(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            ResourceCategory::Workloads,
        ),
        mk(
            "batch",
            "v1",
            "Job",
            "jobs",
            true,
            ResourceCategory::Workloads,
        ),
        mk(
            "batch",
            "v1",
            "CronJob",
            "cronjobs",
            true,
            ResourceCategory::Workloads,
        ),
        ResourceKindRef::service(),
        mk(
            "networking.k8s.io",
            "v1",
            "Ingress",
            "ingresses",
            true,
            ResourceCategory::Networking,
        ),
        mk(
            "",
            "v1",
            "ConfigMap",
            "configmaps",
            true,
            ResourceCategory::Config,
        ),
        mk(
            "",
            "v1",
            "Secret",
            "secrets",
            true,
            ResourceCategory::Config,
        ),
        mk(
            "",
            "v1",
            "PersistentVolumeClaim",
            "persistentvolumeclaims",
            true,
            ResourceCategory::Storage,
        ),
        mk(
            "policy",
            "v1",
            "PodDisruptionBudget",
            "poddisruptionbudgets",
            true,
            ResourceCategory::Workloads,
        ),
        mk(
            "autoscaling",
            "v2",
            "HorizontalPodAutoscaler",
            "horizontalpodautoscalers",
            true,
            ResourceCategory::Workloads,
        ),
        mk(
            "",
            "v1",
            "ServiceAccount",
            "serviceaccounts",
            true,
            ResourceCategory::Rbac,
        ),
        mk(
            "rbac.authorization.k8s.io",
            "v1",
            "Role",
            "roles",
            true,
            ResourceCategory::Rbac,
        ),
        mk(
            "rbac.authorization.k8s.io",
            "v1",
            "ClusterRole",
            "clusterroles",
            false,
            ResourceCategory::Rbac,
        ),
        mk(
            "rbac.authorization.k8s.io",
            "v1",
            "RoleBinding",
            "rolebindings",
            true,
            ResourceCategory::Rbac,
        ),
        mk(
            "rbac.authorization.k8s.io",
            "v1",
            "ClusterRoleBinding",
            "clusterrolebindings",
            false,
            ResourceCategory::Rbac,
        ),
    ]
}

/// Runs headless `--sanitize <out.json|out.sarif>` against `backend`, hydrating cluster resources
/// into the backend snapshot cache before invoking `RunSanitizer` and writing structured JSON or
/// SARIF 2.1.0 atomically via [`write_export_file_atomic`].
pub async fn run_headless_sanitize_with_backend(
    backend: &dyn CoreBackend,
    cluster_id: ClusterId,
    out_path: &Path,
) -> Result<(u8, usize), AppError> {
    run_headless_sanitize_with_backend_timeout(backend, cluster_id, out_path, SNAPSHOT_KIND_TIMEOUT)
        .await
}

/// Runs headless `--sanitize <out.json|out.sarif>` with an explicit per-kind hydration timeout.
pub async fn run_headless_sanitize_with_backend_timeout(
    backend: &dyn CoreBackend,
    cluster_id: ClusterId,
    out_path: &Path,
    per_kind_timeout: Duration,
) -> Result<(u8, usize), AppError> {
    let is_sarif = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            let lower = n.to_ascii_lowercase();
            lower.ends_with(".sarif") || lower.ends_with(".sarif.json")
        });

    let (tx, mut rx) = mpsc::channel(512);
    let root_cancel = CancellationToken::new();
    let active_watch_cancels: Arc<Mutex<HashMap<String, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let collector_cancels = Arc::clone(&active_watch_cancels);

    // Drain `rx` concurrently so large event bursts never deadlock bounded channel senders (`GUI-01`).
    let collector = tokio::spawn(async move {
        let mut report = None;
        let mut sarif_json = None;
        while let Some(ev) = rx.recv().await {
            match ev {
                CoreEvent::ResourceBatch {
                    kind,
                    is_reset: true,
                    ..
                } => {
                    let canonical = kind.canonical_key();
                    if let Ok(mut map) = collector_cancels.lock()
                        && let Some(tok) = map.remove(&canonical)
                    {
                        tok.cancel();
                    }
                }
                CoreEvent::SanitizerCompleted(r) => report = Some(r),
                CoreEvent::SarifExportReady { sarif_json: s, .. } => sarif_json = Some(s),
                _ => {}
            }
        }
        (report, sarif_json)
    });

    if let Err(err) = backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cluster_id.clone(),
            },
            tx.clone(),
            root_cancel.clone(),
        )
        .await
    {
        drop(tx);
        drop(collector.await);
        return Err(err);
    }

    // Hydrate every sanitizer resource kind into the backend's snapshot cache before scanning,
    // cancelling each streaming watch as soon as its initial reset batch arrives. Partial-RBAC
    // Forbidden / NotFound errors on optional kinds are skipped so partial clusters still sanitize.
    for kind in sanitizer_watch_kinds() {
        let canonical = kind.canonical_key();
        let kind_cancel = root_cancel.child_token();
        if let Ok(mut map) = active_watch_cancels.lock() {
            map.insert(canonical.clone(), kind_cancel.clone());
        }

        let cmd = CoreCommand::WatchResourceKind {
            cluster_ids: vec![cluster_id.clone()],
            kind,
            namespace: None,
            namespaces: Vec::new(),
        };
        let timed = tokio::time::timeout(
            per_kind_timeout,
            backend.execute(cmd, tx.clone(), kind_cancel.clone()),
        )
        .await;

        if let Ok(mut map) = active_watch_cancels.lock() {
            map.remove(&canonical);
        }

        match timed {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if !kind_cancel.is_cancelled()
                    && !matches!(err.kind, ErrorKind::Forbidden | ErrorKind::NotFound)
                {
                    drop(tx);
                    drop(collector.await);
                    return Err(err);
                }
            }
            Err(_elapsed) => {
                kind_cancel.cancel();
            }
        }
    }

    let mut post_cmds = vec![CoreCommand::RunSanitizer {
        cluster_id: cluster_id.clone(),
    }];
    if is_sarif {
        post_cmds.push(CoreCommand::ExportSarif {
            cluster_id: cluster_id.clone(),
            pack_id: None,
        });
    }

    for cmd in post_cmds {
        if let Err(err) = backend.execute(cmd, tx.clone(), root_cancel.clone()).await {
            drop(tx);
            drop(collector.await);
            return Err(err);
        }
    }
    drop(tx);

    let (report, sarif_json) = collector
        .await
        .map_err(|e| AppError::internal(format!("sanitizer collector task failed: {e}")))?;

    let report = report.ok_or_else(|| AppError::internal("sanitizer did not produce a report"))?;
    let score = report.score;
    let findings = report.findings.len();

    if is_sarif {
        let content = sarif_json.ok_or_else(|| {
            AppError::internal("SARIF export did not emit a SarifExportReady event")
        })?;
        write_export_file_atomic(out_path, content.as_bytes())?;
    } else {
        let bytes = serde_json::to_vec_pretty(&report)?;
        write_export_file_atomic(out_path, &bytes)?;
    }

    Ok((score, findings))
}

/// Runs the Read-Only MCP JSON-RPC 2.0 server over `stdin`/`stdout` (`clustivo --mcp-stdio`).
///
/// Loads a read-only cluster snapshot from the target `--context` (or `--demo` mock cluster)
/// and serves all 19+ read-only MCP analysis/inspection tools over newline-delimited JSON-RPC
/// without opening any TCP listener or writing credentials to disk.
pub fn run_mcp_stdio_foreground(cli: &CliArgs) -> Result<(), AppError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::internal(format!("failed starting MCP stdio runtime: {e}")))?;

    rt.block_on(async move {
        let (backend, is_demo) = build_headless_backend(cli).await?;
        let cluster_id =
            resolve_target_cluster(backend.as_ref(), cli.context.as_deref(), is_demo).await?;
        let ds = collect_mcp_stdio_data_source(backend.as_ref(), cluster_id).await?;
        let mut mcp_cfg = backend.config().mcp_config;
        mcp_cfg.enabled = true;
        mcp_cfg.read_only = true;
        let res = tokio::task::spawn_blocking(move || {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            serve_mcp_stdio_sync(stdin.lock(), stdout.lock(), &ds, &mcp_cfg)
        })
        .await
        .map_err(|e| AppError::internal(format!("MCP stdio worker failed: {e}")))?;
        backend.shutdown().await;
        res
    })
}

async fn collect_mcp_stdio_data_source(
    backend: &dyn CoreBackend,
    cluster_id: ClusterId,
) -> Result<StaticMcpDataSource, AppError> {
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(256);
    let root_cancel = CancellationToken::new();
    let active_watch_cancels: Arc<Mutex<HashMap<String, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let watch_cancels_collector = Arc::clone(&active_watch_cancels);

    let cid_clone = cluster_id.clone();
    let collector = tokio::spawn(async move {
        let mut snap = clustivo_types::ClusterSnapshot {
            cluster_id: cid_clone,
            read_only: true,
            ..Default::default()
        };
        while let Some(ev) = rx.recv().await {
            match ev {
                CoreEvent::ClusterStateChanged { version, .. } if version.is_some() => {
                    snap.server_version = version;
                }
                CoreEvent::NamespacesUpdated { namespaces, .. } => {
                    snap.namespaces = namespaces;
                }
                CoreEvent::ControlPlaneUpdated { health, .. } => {
                    snap.control_plane = Some(health);
                }
                CoreEvent::ResourceBatch {
                    kind,
                    is_reset,
                    upserts,
                    ..
                } => {
                    let key = kind.canonical_key();
                    let entry = snap.kind_records_mut(key.clone());
                    if is_reset {
                        entry.clear();
                    }
                    entry.extend(upserts);
                    if is_reset
                        && let Ok(map) = watch_cancels_collector.lock()
                        && let Some(tok) = map.get(&key)
                    {
                        tok.cancel();
                    }
                }
                _ => {}
            }
        }
        snap
    });

    for cmd in [
        CoreCommand::ConnectCluster {
            cluster_id: cluster_id.clone(),
        },
        CoreCommand::ProbeControlPlane {
            cluster_id: cluster_id.clone(),
        },
    ] {
        if let Err(err) = backend.execute(cmd, tx.clone(), root_cancel.clone()).await {
            drop(tx);
            drop(collector.await);
            return Err(err);
        }
    }

    let watch_kinds = [
        ResourceKindRef::node(),
        ResourceKindRef::pod(),
        ResourceKindRef::deployment(),
        ResourceKindRef::replica_set(),
        ResourceKindRef::service(),
        ResourceKindRef::event(),
        ResourceKindRef::config_map(),
    ];
    for kind in watch_kinds {
        let canonical = kind.canonical_key();
        let kind_cancel = root_cancel.child_token();
        if let Ok(mut map) = active_watch_cancels.lock() {
            map.insert(canonical.clone(), kind_cancel.clone());
        }
        let cmd = CoreCommand::WatchResourceKind {
            cluster_ids: vec![cluster_id.clone()],
            kind,
            namespace: None,
            namespaces: Vec::new(),
        };
        let timed = tokio::time::timeout(
            SNAPSHOT_KIND_TIMEOUT,
            backend.execute(cmd, tx.clone(), kind_cancel.clone()),
        )
        .await;
        if let Ok(mut map) = active_watch_cancels.lock() {
            map.remove(&canonical);
        }
        if timed.is_err() {
            kind_cancel.cancel();
        }
    }

    drop(tx);
    let snap = collector
        .await
        .map_err(|e| AppError::internal(format!("mcp-stdio collector task failed: {e}")))?;

    let mut ds = StaticMcpDataSource::default();
    ds.snapshots.insert(cluster_id, snap);
    Ok(ds)
}

/// Top-level synchronous entrypoint executing headless `--diff`, `--snapshot`, and `--sanitize`
/// flags and returning a process exit code (`0` on success, `1` on error).
pub fn execute_headless_cli(cli: &CliArgs) -> Result<String, AppError> {
    let mut lines = Vec::new();

    if let Some((left, right)) = &cli.diff_files {
        let (changed, diff_text) = run_headless_diff(left, right, cli.diff_out.as_deref())?;
        if changed {
            if let Some(out) = &cli.diff_out {
                lines.push(format!("Wrote unified YAML diff -> {}", out.display()));
            } else {
                lines.push(diff_text);
            }
        } else {
            lines.push("No semantic YAML differences (volatile fields stripped).".to_owned());
        }
    }

    if cli.snapshot_out.is_some() || cli.sanitize_out.is_some() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| AppError::internal(format!("failed starting CLI runtime: {e}")))?;

        let (backend, is_demo) = rt.block_on(build_headless_backend(cli))?;
        let cluster_id = rt.block_on(resolve_target_cluster(
            backend.as_ref(),
            cli.context.as_deref(),
            is_demo,
        ))?;

        if let Some(out_path) = &cli.snapshot_out {
            let count = rt.block_on(run_headless_snapshot_with_backend(
                backend.as_ref(),
                cluster_id.clone(),
                out_path,
            ))?;
            lines.push(format!(
                "Snapshot exported ({count} resources, cluster `{}`) -> {}",
                cluster_id.0,
                out_path.display()
            ));
        }

        if let Some(out_path) = &cli.sanitize_out {
            let (score, findings) = rt.block_on(run_headless_sanitize_with_backend(
                backend.as_ref(),
                cluster_id.clone(),
                out_path,
            ))?;
            lines.push(format!(
                "Sanitizer report exported (score {score}%, {findings} findings, cluster `{}`) -> {}",
                cluster_id.0,
                out_path.display()
            ));
        }

        rt.block_on(backend.shutdown());
    }

    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use clustivo_platform::updater::trampoline::write_handoff_manifest_atomic;
    use clustivo_types::{InstallOrigin, UpdateHandoffManifest};

    use super::*;

    #[test]
    fn cli_args_parse_trampoline_and_headless_companion_flags() {
        let args = CliArgs::parse_from([
            "--apply-staged-update",
            "--manifest",
            "/tmp/update_handoff.json",
            "--post-update-handoff",
            "--demo",
            "--read-only",
            "--context",
            "prod-us-east",
            "--theme",
            "k9s-dense",
            "--lang",
            "vi",
            "--snapshot",
            "/tmp/snap.json",
            "--sanitize",
            "/tmp/report.sarif",
            "--diff",
            "/tmp/a.yaml",
            "/tmp/b.yaml",
            "-o",
            "/tmp/out.diff",
        ])
        .expect("parse valid cli flags");
        assert!(args.apply_staged_update);
        assert_eq!(
            args.manifest,
            Some(PathBuf::from("/tmp/update_handoff.json"))
        );
        assert!(args.post_update_handoff);
        assert!(args.demo);
        assert!(args.read_only);
        assert_eq!(args.context.as_deref(), Some("prod-us-east"));
        assert_eq!(args.theme, Some(ThemeKind::K9sDense));
        assert_eq!(args.lang, Some(Language::Vi));
        assert_eq!(args.snapshot_out, Some(PathBuf::from("/tmp/snap.json")));
        assert_eq!(args.sanitize_out, Some(PathBuf::from("/tmp/report.sarif")));
        assert_eq!(
            args.diff_files,
            Some((PathBuf::from("/tmp/a.yaml"), PathBuf::from("/tmp/b.yaml")))
        );
        assert_eq!(args.diff_out, Some(PathBuf::from("/tmp/out.diff")));
        assert!(args.has_headless_cli_command());
    }

    #[test]
    fn headless_diff_strips_volatile_fields_and_emits_unified_diff() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.yaml");
        let b = dir.path().join("b.yaml");
        let out = dir.path().join("out.diff");

        std::fs::write(
            &a,
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  uid: 111\n  resourceVersion: \"10\"\n  managedFields:\n    - manager: kubectl\nspec:\n  replicas: 2\n",
        )
        .expect("write a");
        std::fs::write(
            &b,
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  uid: 222\n  resourceVersion: \"99\"\n  managedFields:\n    - manager: helm\nspec:\n  replicas: 4\n",
        )
        .expect("write b");

        let (changed, diff_text) = run_headless_diff(&a, &b, Some(&out)).expect("diff");
        assert!(changed);
        assert!(diff_text.contains("-  replicas: 2"));
        assert!(diff_text.contains("+  replicas: 4"));
        assert!(!diff_text.contains("resourceVersion"));
        assert!(!diff_text.contains("managedFields"));
        assert_eq!(std::fs::read_to_string(&out).expect("read out"), diff_text);
    }

    #[test]
    fn headless_snapshot_and_sanitize_json_and_sarif_export_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let snap_path = dir.path().join("snapshot.json");
        let san_json = dir.path().join("sanitizer.json");
        let san_sarif = dir.path().join("sanitizer.sarif");

        let cli = CliArgs {
            demo: true,
            snapshot_out: Some(snap_path.clone()),
            sanitize_out: Some(san_json.clone()),
            ..Default::default()
        };
        let msg = execute_headless_cli(&cli).expect("headless snapshot + sanitize json");
        assert!(msg.contains("Snapshot exported"));
        assert!(msg.contains("Sanitizer report exported"));

        let snap_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&snap_path).expect("read snap"))
                .expect("valid snap json");
        assert_eq!(snap_val["schema"], "clustivo.snapshot.v1");
        assert!(snap_val["total_resources"].as_u64().unwrap_or(0) > 0);

        let san_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&san_json).expect("read san"))
                .expect("valid san json");
        assert!(san_val["score"].as_u64().is_some());

        // SARIF export
        let cli_sarif = CliArgs {
            demo: true,
            sanitize_out: Some(san_sarif.clone()),
            ..Default::default()
        };
        execute_headless_cli(&cli_sarif).expect("headless sanitize sarif");
        let sarif_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&san_sarif).expect("read sarif"))
                .expect("valid sarif json");
        assert_eq!(sarif_val["version"], "2.1.0");
    }

    #[test]
    fn post_update_startup_confirms_boot_and_acknowledges_rollback_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(dir.path().to_path_buf());
        let mpath = handoff_manifest_path(&paths.state_dir);

        let manifest = UpdateHandoffManifest {
            schema_version: 1,
            state: RollbackState::RolledBack,
            created_at_ms: 1000,
            updated_at_ms: 2000,
            parent_pid: 0,
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: "abc".to_owned(),
            origin: InstallOrigin::StandaloneBinary {
                exe_path: "/tmp/clustivo".to_owned(),
            },
            staged_binary: "/tmp/staged".to_owned(),
            target_binary: "/tmp/clustivo".to_owned(),
            backup_binary: None,
            relaunch_target: None,
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            already_swapped: false,
            failure_reason: Some("exit status 1".to_owned()),
        };
        write_handoff_manifest_atomic(&mpath, &manifest).expect("write manifest");

        let first = process_post_update_startup(&paths, None);
        assert_eq!(
            first.rollback_notice,
            Some(("0.2.0".to_owned(), "exit status 1".to_owned()))
        );

        // Second boot should not repeat the acknowledged rollback banner!
        let second = process_post_update_startup(&paths, None);
        assert!(second.rollback_notice.is_none());
    }

    #[test]
    fn cli_args_parse_daemon_flags_and_subcommands() {
        let fg = CliArgs::parse_from([
            "--daemon",
            "--daemon-socket",
            "/tmp/clustivo-test.sock",
            "--idle-timeout",
            "120",
        ])
        .expect("parse --daemon foreground flags");
        assert!(fg.run_daemon);
        assert_eq!(
            fg.daemon_socket,
            Some(PathBuf::from("/tmp/clustivo-test.sock"))
        );
        assert_eq!(fg.daemon_idle_timeout, Some(120));
        assert!(!fg.no_daemon);
        assert_eq!(fg.daemon_subcommand, None);

        let status = CliArgs::parse_from(["daemon", "status", "--json"])
            .expect("parse daemon status --json");
        assert_eq!(status.daemon_subcommand, Some(DaemonSubcommand::Status));
        assert!(status.json_output);

        let stop =
            CliArgs::parse_from(["daemon", "stop", "--force"]).expect("parse daemon stop --force");
        assert_eq!(stop.daemon_subcommand, Some(DaemonSubcommand::Stop));
        assert!(stop.force);

        let restart = CliArgs::parse_from(["daemon", "restart", "--force", "--json"])
            .expect("parse daemon restart");
        assert_eq!(restart.daemon_subcommand, Some(DaemonSubcommand::Restart));
        assert!(restart.force);
        assert!(restart.json_output);

        let no_daemon = CliArgs::parse_from(["--no-daemon"]).expect("parse --no-daemon");
        assert!(no_daemon.no_daemon);

        assert!(CliArgs::parse_from(["daemon"]).is_err());
        assert!(CliArgs::parse_from(["daemon", "bogus"]).is_err());
        assert!(CliArgs::parse_from(["--idle-timeout", "not-a-number"]).is_err());
        assert!(CliArgs::usage().contains("--daemon"));
        assert!(CliArgs::usage().contains("--no-daemon"));
        assert!(CliArgs::usage().contains("daemon status"));
    }

    #[test]
    fn cli_args_parse_web_server_flags_and_build_config() {
        let cli = CliArgs::parse_from([
            "--web-server",
            "--bind",
            "0.0.0.0:9090",
            "--allow-remote",
            "--web-auth-token-env",
            "CLUSTIVO_TEST_WEB_TOKEN",
            "--web-oidc-header",
            "X-Forwarded-Email",
            "--web-oidc-groups-header",
            "X-Forwarded-Groups",
            "--web-oidc-token-header",
            "X-Forwarded-Access-Token",
            "--web-trusted-proxy-cidr",
            "10.0.0.0/8",
            "--web-trusted-proxy-cidr",
            "172.16.0.0/12",
            "--web-public-host",
            "k8s.example.com",
            "--web-public-host",
            "k8s-internal.example.com",
            "--web-tls-cert",
            "/etc/clustivo/tls.crt",
            "--web-tls-key",
            "/etc/clustivo/tls.key",
            "--web-allow-mutations",
        ])
        .expect("parse --web-server flags");

        assert!(cli.web_server);
        assert_eq!(cli.web_bind.as_deref(), Some("0.0.0.0:9090"));
        assert!(cli.web_allow_remote);
        assert_eq!(
            cli.web_auth_token_env.as_deref(),
            Some("CLUSTIVO_TEST_WEB_TOKEN")
        );
        assert_eq!(cli.web_oidc_header.as_deref(), Some("X-Forwarded-Email"));
        assert_eq!(
            cli.web_oidc_groups_header.as_deref(),
            Some("X-Forwarded-Groups")
        );
        assert_eq!(
            cli.web_oidc_token_header.as_deref(),
            Some("X-Forwarded-Access-Token")
        );
        assert_eq!(
            cli.web_trusted_proxy_cidrs,
            vec!["10.0.0.0/8", "172.16.0.0/12"]
        );
        assert_eq!(
            cli.web_public_hosts,
            vec!["k8s.example.com", "k8s-internal.example.com"]
        );
        assert_eq!(
            cli.web_tls_cert,
            Some(PathBuf::from("/etc/clustivo/tls.crt"))
        );
        assert_eq!(
            cli.web_tls_key,
            Some(PathBuf::from("/etc/clustivo/tls.key"))
        );
        assert!(cli.web_allow_mutations);
        assert!(!cli.web_read_only);

        let cfg = build_web_server_config_with_env(&cli, |name| {
            assert_eq!(name, "CLUSTIVO_TEST_WEB_TOKEN");
            Some("super-secret-remote-bearer-token-32chars".to_owned())
        })
        .expect("valid remote web server config");
        assert!(cfg.enabled);
        assert_eq!(cfg.bind_address, "0.0.0.0:9090");
        assert!(cfg.allow_remote);
        assert!(!cfg.read_only);
        assert_eq!(cfg.auth_mode, WebAuthMode::BearerOrOidcProxy);
        assert_eq!(cfg.trusted_proxy_cidrs, vec!["10.0.0.0/8", "172.16.0.0/12"]);
        assert_eq!(
            cfg.allowed_hosts,
            vec!["k8s.example.com", "k8s-internal.example.com"]
        );
        assert_eq!(cfg.tls_cert_path.as_deref(), Some("/etc/clustivo/tls.crt"));
        assert_eq!(cfg.tls_key_path.as_deref(), Some("/etc/clustivo/tls.key"));

        // Default loopback config is read-only with loopback trusted proxy CIDRs.
        let default_cli = CliArgs::parse_from(["--web-server"]).expect("parse default web");
        let default_cfg = build_web_server_config(&default_cli).expect("default loopback web cfg");
        assert_eq!(default_cfg.bind_address, "127.0.0.1:8787");
        assert!(default_cfg.read_only);
        assert!(!default_cfg.allow_remote);
        assert_eq!(default_cfg.auth_mode, WebAuthMode::BearerToken);
        assert!(
            default_cfg
                .trusted_proxy_cidrs
                .iter()
                .any(|c| c == "127.0.0.1/32")
        );

        // Fail-closed: --allow-remote without auth must error.
        let remote_no_auth = CliArgs::parse_from(["--web-server", "--allow-remote"])
            .expect("parse remote without auth");
        assert!(build_web_server_config(&remote_no_auth).is_err());

        // Fail-closed: missing auth token env var must error.
        let missing_env = CliArgs::parse_from([
            "--web-server",
            "--web-auth-token-env",
            "CLUSTIVO_UNSET_TOKEN_ENV",
        ])
        .expect("parse missing env");
        assert!(build_web_server_config_with_env(&missing_env, |_| None).is_err());

        // Conflicting --web-read-only + --web-allow-mutations must error.
        let conflict =
            CliArgs::parse_from(["--web-server", "--web-read-only", "--web-allow-mutations"])
                .expect("parse conflict");
        assert!(build_web_server_config(&conflict).is_err());

        // OIDC-only mode selects WebAuthMode::OidcProxyHeader.
        let oidc_cli = CliArgs::parse_from([
            "--web-server",
            "--allow-remote",
            "--web-oidc-header",
            "X-Auth-Request-User",
        ])
        .expect("parse oidc only");
        let oidc_cfg = build_web_server_config(&oidc_cli).expect("valid oidc config");
        assert_eq!(oidc_cfg.auth_mode, WebAuthMode::OidcProxyHeader);
        assert!(oidc_cfg.read_only);
    }

    #[test]
    fn headless_backend_fails_closed_without_kubeconfig_or_demo_t4_02() {
        let cli = CliArgs {
            snapshot_out: Some(PathBuf::from("/tmp/out.json")),
            ..Default::default()
        };
        let err = ensure_headless_kubeconfig_present(&cli, false)
            .expect_err("headless mode must fail closed when no kubeconfig exists");
        assert_eq!(err.kind, ErrorKind::NotFound);
        assert!(err.message.contains("--kubeconfig"));
        assert!(err.message.contains("--demo"));

        // Explicit --demo bypasses kubeconfig check.
        let demo_cli = CliArgs {
            demo: true,
            snapshot_out: Some(PathBuf::from("/tmp/out.json")),
            ..Default::default()
        };
        assert!(ensure_headless_kubeconfig_present(&demo_cli, false).is_ok());

        // Missing explicit --kubeconfig fails closed.
        let missing_kc = CliArgs {
            kubeconfig: Some(PathBuf::from("/nonexistent/clustivo-t4-02-kubeconfig")),
            snapshot_out: Some(PathBuf::from("/tmp/out.json")),
            ..Default::default()
        };
        let kc_err = ensure_headless_kubeconfig_present(&missing_kc, false)
            .expect_err("explicit missing kubeconfig must fail closed");
        assert_eq!(kc_err.kind, ErrorKind::NotFound);
        assert!(kc_err.message.contains("--demo"));
    }

    #[tokio::test]
    async fn cli_parses_mcp_stdio_and_collects_demo_snapshot_for_stdio_roundtrip() {
        let cli = CliArgs::parse_from(["--mcp-stdio", "--demo"]).expect("parse --mcp-stdio --demo");
        assert!(cli.mcp_stdio);
        assert!(cli.demo);
        assert!(CliArgs::usage().contains("--mcp-stdio"));

        let backend = MockCoreBackend::new();
        let cid = ClusterId::from(PROD_CLUSTER_ID);
        let ds = collect_mcp_stdio_data_source(&backend, cid)
            .await
            .expect("collect demo snapshot");
        let (client_in, server_in) = tokio::io::duplex(16 * 1024);
        let (server_out, client_out) = tokio::io::duplex(16 * 1024);
        let mut cfg = backend.config().mcp_config;
        cfg.enabled = true;
        cfg.read_only = true;
        let srv = tokio::spawn(async move {
            clustivo_core::serve_mcp_stdio(
                tokio::io::BufReader::new(server_in),
                server_out,
                Arc::new(ds),
                cfg,
            )
            .await
        });

        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let mut w = client_in;
        let mut r = tokio::io::BufReader::new(client_out);
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
            .await
            .unwrap();
        drop(w);
        let mut resp = String::new();
        r.read_line(&mut resp).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(resp.trim()).unwrap();
        assert!(parsed["result"]["tools"].as_array().unwrap().len() >= 19);
        srv.await.unwrap().unwrap();
    }

    #[test]
    fn run_trampoline_from_manifest_logs_errors_even_when_stderr_is_null() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing_manifest = tmp.path().join("update_handoff.json");
        let err = run_trampoline_from_manifest(&missing_manifest)
            .expect_err("missing manifest must return Err");
        assert!(err.message.contains("not found") || err.message.contains("manifest"));

        let log_path = tmp.path().join("update-trampoline.log");
        let log_text = std::fs::read_to_string(&log_path).expect("trampoline log must exist");
        assert!(log_text.contains("trampoline started"), "log: {log_text}");
        assert!(log_text.contains("trampoline FAILED"), "log: {log_text}");
    }

    #[test]
    fn process_post_update_startup_logs_confirmed_and_rollback_notices() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        std::fs::create_dir_all(&paths.state_dir).expect("create state dir");
        let manifest_path = handoff_manifest_path(&paths.state_dir);

        let manifest = clustivo_types::update::UpdateHandoffManifest {
            schema_version: 1,
            state: RollbackState::AppliedUnverified,
            created_at_ms: 1_750_000_000_000,
            updated_at_ms: 1_750_000_000_000,
            parent_pid: std::process::id(),
            previous_version: "0.2.0".to_owned(),
            target_version: "0.3.0".to_owned(),
            sha256_verified: "abc".to_owned(),
            origin: clustivo_types::InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            staged_binary: "/tmp/staged".to_owned(),
            target_binary: "/Applications/Clustivo.app/Contents/MacOS/clustivo".to_owned(),
            backup_binary: None,
            relaunch_target: Some("/Applications/Clustivo.app".to_owned()),
            relaunch_args: vec!["--post-update-handoff".to_owned()],
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: Some("/Applications/Clustivo.app".to_owned()),
            already_swapped: true,
            failure_reason: None,
        };
        clustivo_platform::updater::trampoline::write_handoff_manifest_atomic(
            &manifest_path,
            &manifest,
        )
        .expect("write manifest");
        let outcome = process_post_update_startup(&paths, None);
        assert_eq!(outcome.confirmed_version.as_deref(), Some("0.3.0"));
        let log_text = std::fs::read_to_string(paths.state_dir.join("update-trampoline.log"))
            .expect("read log");
        assert!(
            log_text.contains("post-update boot confirmed for v0.3.0"),
            "log: {log_text}"
        );

        // Also surface PendingSwap failures when the trampoline wrote a failure_reason
        // before completing swap (previously silently ignored on manual reopen).
        let failed_pending = clustivo_types::update::UpdateHandoffManifest {
            state: RollbackState::PendingSwap,
            updated_at_ms: 1_750_000_000_999,
            failure_reason: Some(
                "permission denied swapping /Applications/Clustivo.app".to_owned(),
            ),
            ..manifest
        };
        clustivo_platform::updater::trampoline::write_handoff_manifest_atomic(
            &manifest_path,
            &failed_pending,
        )
        .expect("write failed pending manifest");
        let failed_outcome = process_post_update_startup(&paths, None);
        assert_eq!(
            failed_outcome.rollback_notice,
            Some((
                "0.3.0".to_owned(),
                "permission denied swapping /Applications/Clustivo.app".to_owned()
            ))
        );
        // Re-running startup must NOT show the same notice twice.
        let second_outcome = process_post_update_startup(&paths, None);
        assert_eq!(second_outcome.rollback_notice, None);
    }
}
