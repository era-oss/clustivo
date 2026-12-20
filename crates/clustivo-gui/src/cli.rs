//! CLI argument parser, F-17 auto-updater trampoline & post-update boot verification,
//! and F-16.5 Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`).
//!
//! Compiles cleanly both with `rune-ui` enabled and with `--no-default-features`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clustivo_core::{CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, RealCoreBackend};
use clustivo_platform::updater::trampoline::{
    cleanup_stale_update_artifacts, confirm_post_update_boot, handoff_manifest_path,
    read_handoff_manifest, run_staged_update_trampoline,
};
use clustivo_platform::{StandardPaths, write_export_file_atomic};
use clustivo_types::{
    AppError, ClusterId, CoreCommand, CoreEvent, ErrorKind, Language, ResourceCategory,
    ResourceKindRef, ResourceRecord, RollbackState, ThemeKind,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Filename inside `state_dir` recording the `updated_at_ms` of the last acknowledged rollback.
const ROLLBACK_ACK_FILENAME: &str = "update_rollback_ack.txt";

/// Default per-kind timeout waiting for initial `ResourceBatch { is_reset: true }` in `--snapshot`.
const SNAPSHOT_KIND_TIMEOUT: Duration = Duration::from_secs(30);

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
}

impl CliArgs {
    /// Human-readable CLI usage summary for `--help` and argument parse errors.
    #[must_use]
    pub const fn usage() -> &'static str {
        "Usage: clustivo [OPTIONS]\n\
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

/// Checks `state_dir/update_handoff.json` on startup, confirms healthy post-update boot,
/// surfaces any unacknowledged crash-rollback once, and cleans stale update artifacts.
pub fn process_post_update_startup(
    paths: &StandardPaths,
    current_exe: Option<&Path>,
) -> StartupUpdateOutcome {
    let mut outcome = StartupUpdateOutcome::default();
    let mpath = handoff_manifest_path(&paths.state_dir);

    if let Ok(Some(before)) = read_handoff_manifest(&mpath) {
        match before.state {
            RollbackState::AppliedUnverified => {
                if let Ok(Some(confirmed)) = confirm_post_update_boot(&paths.state_dir)
                    && confirmed.state == RollbackState::Confirmed
                {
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
                    outcome.rollback_notice = Some((
                        before.target_version,
                        before
                            .failure_reason
                            .unwrap_or_else(|| "unexpected non-zero exit during boot".to_owned()),
                    ));
                }
            }
            RollbackState::PendingSwap | RollbackState::Confirmed => {}
        }
    }

    outcome.cleaned_artifacts = cleanup_stale_update_artifacts(paths, current_exe);
    outcome
}

/// Executes the pure-Rust staged-update trampoline directly from `--manifest <path>`.
pub fn run_trampoline_from_manifest(manifest_path: &Path) -> Result<String, AppError> {
    let outcome = run_staged_update_trampoline(manifest_path)?;
    Ok(format!(
        "Trampoline completed in state {:?}: {}",
        outcome.state, outcome.detail
    ))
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

fn build_headless_backend(cli: &CliArgs) -> Result<(Arc<dyn CoreBackend>, bool), AppError> {
    validate_explicit_kubeconfig(cli)?;
    if cli.demo || (cli.kubeconfig.is_none() && !has_available_kubeconfig(None)) {
        Ok((Arc::new(MockCoreBackend::new()), true))
    } else {
        let real = RealCoreBackend::new()?;
        real.apply_session_overrides(cli.kubeconfig.as_deref(), true);
        Ok((Arc::new(real), false))
    }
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

        let (backend, is_demo) = build_headless_backend(cli)?;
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
}
