//! Layer 2 UI-agnostic async orchestrator (`CoreBackend`, `SafetyGuard`, `RealCoreBackend`,
//! rich deterministic `MockCoreBackend`, and modular Layer 2 engines for Plugins, Security/Trivy,
//! Cloud Wizards, Workspace Presets, OpenCost, Ask-First AI/ACP, Loopback Read-Only MCP, and
//! lightweight WASM Extension ABI validation).

pub mod ai_acp;
pub mod cloud_wizards;
pub mod daemon;
pub mod diagnostics;
pub mod http_local;
pub mod mcp;
pub mod mock;
mod mock_ops;
pub mod mock_seed;
pub mod opencost;
pub mod plugins;
pub mod presets;
pub mod real;
mod real_helpers;
mod real_ops;
pub mod safety;
pub mod security;
pub mod updater;
pub mod wasm_abi;

use std::sync::Arc;

use async_trait::async_trait;
use clustivo_platform::StandardPaths;
use clustivo_types::{
    AppConfig, AppError, CoreCommand, CoreEvent, DaemonStatusInfo, PlatformProfile,
};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

pub use ai_acp::{
    AiApprovalStore, AiPromptOutcome, PendingAiProposal, build_redacted_ai_context,
    create_scoped_agent_kubeconfig, discover_ai_agents, outcome_to_events, run_ai_prompt,
    validate_ai_http_auth_transport,
};
pub use cloud_wizards::{
    build_import_command_args, discover_cloud_clusters, import_cloud_cluster_non_destructive,
    parse_aks_clusters_json, parse_eks_clusters_json, parse_gke_clusters_json,
    validate_cloud_cli_token, validate_discovered_cloud_cluster,
};
pub use diagnostics::{
    CLUSTIVO_GITHUB_ISSUES_URL, ClustivoDiagnosticEnv, GITHUB_ISSUE_URL_BUDGET_UNIX,
    GITHUB_ISSUE_URL_BUDGET_WINDOWS, build_prefilled_github_issue_url,
    build_prefilled_github_issue_url_with_budget, describe_filter_summary, format_bundle_json,
    format_bundle_markdown, format_single_error_markdown, format_utc_timestamp,
    merge_error_log_sources, redact_diagnostic_text, save_diagnostic_report_to_dir,
    save_diagnostic_report_to_path,
};
pub use mcp::{LocalMcpServer, McpDataSource, StaticMcpDataSource, dispatch_jsonrpc_message};
pub use mock::MockCoreBackend;
pub use mock_seed::{DEV_CLUSTER_ID, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
pub use opencost::{
    build_opencost_allocation_url, estimate_local_allocations, fetch_opencost_allocations,
    parse_opencost_allocation_json,
};
pub use plugins::{
    DEFAULT_PLUGIN_TIMEOUT, PluginContext, execute_plugin_action, expand_plugin_arg, load_plugins,
    save_plugins, truncate_plugin_output, validate_plugin,
};
pub use presets::{
    contains_forbidden_secret_fields, export_workspace_preset, import_workspace_preset,
    import_workspace_preset_with_options, sanitize_url_template,
};
pub use real::RealCoreBackend;
pub use real_helpers::{
    apply_watch_batch_to_snapshot, format_resource_export, redact_helm_release_detail,
    redact_snapshot_for_storage,
};
pub use safety::{ConfirmationLevel, MutationAction, REDACTED_MARKER, SafetyGuard};
pub use security::{
    TRIVY_NOT_INSTALLED_CODE, extract_trivy_operator_reports, parse_security_severity,
    parse_trivy_cli_json, parse_trivy_operator_crd, run_trivy_cli_scan,
};
pub use updater::{
    ConditionalReleaseFetch, UpdateEngine, UpdateInstallPlan, build_active_sessions_warning,
    check_github_release_cached_with, evaluate_macos_signing_warning, host_dist_target_triple,
    inspect_macos_signing_warning_with, interpret_github_http_response, is_newer_version,
    parse_github_releases_json_for_channel, plan_update_install, resolve_update_target_binary,
    select_bundle_asset, select_checksum_url, select_minisig_url,
    strip_release_install_boilerplate, strip_v_prefix,
};
pub use wasm_abi::{
    CLUSTIVO_WASM_ABI_VERSION, LoadedWasmExtension, MAX_WASM_MODULE_BYTES, WASM_BINARY_VERSION_1,
    WASM_MAGIC, WasmBinaryInfo, WasmCapability, WasmExtensionManifest,
    discover_wasm_extension_summaries, discover_wasm_extensions, load_wasm_extension_dir,
    loaded_extension_to_summary, parse_extension_manifest_toml, verify_wasm_binary_header,
};

/// Runtime execution mode of a [`CoreBackend`] instance (`F-19`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendMode {
    /// Local in-process backend (standalone mode, `--no-daemon`, or `--demo`).
    Standalone,
    /// Multiplexed IPC client connected to a shared local background daemon.
    Daemon { pid: u32, endpoint: String },
}

/// Control & Pub/Sub subscription interface exposed by daemon-backed [`CoreBackend`] instances.
#[async_trait]
pub trait DaemonControl: Send + Sync {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, AppError>;
    async fn request_shutdown(&self, force: bool) -> Result<(bool, String), AppError>;
    async fn restart_daemon(&self) -> Result<DaemonStatusInfo, AppError>;
    async fn subscribe_events(
        &self,
        topics: daemon::DaemonTopicSet,
    ) -> Result<broadcast::Receiver<daemon::DaemonPushEvent>, AppError>;
    fn daemon_endpoint(&self) -> clustivo_platform::DaemonEndpoint;
    fn daemon_pid(&self) -> Option<u32>;
}

/// UI-agnostic async execution contract implemented by [`RealCoreBackend`], [`MockCoreBackend`],
/// and [`daemon::DaemonCoreBackend`].
#[async_trait]
pub trait CoreBackend: Send + Sync {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError>;

    /// Gracefully shuts down long-lived background tasks, terminals, tunnels, debug pods,
    /// MCP listeners, and checkpoints local storage (`CONC-06`).
    async fn shutdown(&self) {}

    /// Runs the live filesystem kubeconfig watcher streaming `CoreEvent::CatalogUpdated`
    /// until `cancel` triggers or `events` closes (`CONC-18`).
    async fn watch_kubeconfig_catalog(
        &self,
        _events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), AppError> {
        Ok(())
    }

    fn profile(&self) -> PlatformProfile;
    fn config(&self) -> AppConfig;
    fn paths(&self) -> StandardPaths;

    /// Returns whether this backend executes locally or against a shared background daemon.
    fn backend_mode(&self) -> BackendMode {
        BackendMode::Standalone
    }

    /// Returns the [`DaemonControl`] handle when connected to a shared background daemon.
    fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
        None
    }
}
