//! Layer 2 UI-agnostic async orchestrator (`CoreBackend`, `SafetyGuard`, `RealCoreBackend`,
//! rich deterministic `MockCoreBackend`, and modular Layer 2 engines for Plugins, Security/Trivy,
//! Cloud Wizards, Workspace Presets, OpenCost, Ask-First AI/ACP, Loopback Read-Only MCP, and
//! lightweight WASM Extension ABI validation).

pub mod ai_acp;
pub mod ai_acp_stream;
pub mod case_replay;
pub mod cloud_wizards;
pub mod crossplane_whatif;
pub mod daemon;
pub mod diagnostics;
pub mod gitops_pr;
pub mod http_local;
pub mod hubble_bridge;
pub mod k8s_ro_proxy;
pub mod local_clusters;
pub mod mcp;
pub mod mock;
mod mock_ops;
mod mock_p0;
mod mock_p1;
mod mock_p2;
pub mod mock_seed;
mod mock_v020;
pub mod obs_net_handlers;
pub mod opencost;
pub mod otlp_receiver;
pub mod plugins;
pub mod presets;
pub mod real;
mod real_helpers;
mod real_ops;
mod real_p0;
mod real_p1;
mod real_p2;
mod real_v020;
pub mod runtime_sec;
pub mod safety;
pub mod security;
pub mod team_sync;
pub mod traffic_intercept;
pub mod updater;
pub mod wasm_abi;
pub mod wasm_catalog;
pub mod wasm_registry;
pub mod wasm_runtime;
pub mod web_assets;
pub mod web_server;

use std::sync::Arc;

use async_trait::async_trait;
use clustivo_platform::StandardPaths;
use clustivo_types::{
    AppConfig, AppError, CoreCommand, CoreEvent, DaemonStatusInfo, PlatformProfile,
};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

pub use ai_acp::{
    AcpCliLaunchOptions, AiApprovalStore, AiPromptOutcome, EphemeralAiContextGuard,
    EphemeralMcpConfigGuard, MAX_INTERACTIVE_INITIAL_PROMPT_BYTES, PendingAiProposal,
    attach_confirmation_name, build_acp_cli_args, build_acp_cli_args_with_options,
    build_interactive_ai_terminal_args, build_interactive_ai_terminal_args_with_prompt,
    build_redacted_ai_context, build_redacted_ai_context_with_logs, create_scoped_agent_kubeconfig,
    create_scoped_agent_kubeconfig_with_auth, discover_ai_agents, outcome_to_events,
    prompt_exceeds_argv_cap, resolve_ai_cli_binary, run_ai_prompt, validate_ai_http_auth_transport,
};
pub use ai_acp_stream::{
    AiStreamLaunchSpec, AiStreamOutcome, ClaudeStreamEvent, drive_acp_stdio_exchange,
    drive_pi_rpc_jsonl_exchange, parse_claude_stream_json_line, parse_structured_ai_proposals,
    run_acp_stdio_process, run_pi_rpc_jsonl_process, supports_native_acp_stdio,
};
pub use case_replay::{CaseBundleBuildInput, build_sanitized_case_bundle};
pub use cloud_wizards::{
    CloudClusterDiffMetadata, build_import_command_args, context_matches_cluster_name,
    discover_cloud_clusters, import_cloud_cluster_non_destructive, is_gke_zonal_location,
    parse_aks_clusters_json, parse_cloud_clusters_with_metadata, parse_eks_clusters_json,
    parse_gke_clusters_json, validate_cloud_cli_token, validate_discovered_cloud_cluster,
};
pub use clustivo_analysis::billing_csv::{
    MAX_BILLING_CSV_BYTES, MAX_BILLING_CSV_ROWS, MAX_BILLING_RECONCILIATION_ROWS,
    MAX_CSV_RECORD_BYTES, detect_billing_provider, neutralize_csv_formula_cell,
    parse_and_reconcile_billing_csv, reconcile_billing_report_with_snapshot,
    render_billing_reconciliation_csv,
};
pub use clustivo_analysis::openapi_form::{
    MAX_FORM_DEPTH, MAX_FORM_FIELDS, build_openapi_form_schema, build_openapi_form_schema_from_doc,
    get_json_value_at_path, is_excluded_form_kind, set_json_value_at_path,
    validate_openapi_form_values,
};
pub use clustivo_analysis::snapshot_diff::{
    SnapshotDiffSummary, format_snapshot_diff_markdown, summarize_snapshot_diff,
};
pub use crossplane_whatif::{
    DEFAULT_WHAT_IF_RISKY_YAML, build_mock_crossplane_raw, default_what_if_preview_request,
};
pub use diagnostics::{
    CLUSTIVO_GITHUB_ISSUES_URL, ClustivoDiagnosticEnv, GITHUB_ISSUE_URL_BUDGET_UNIX,
    GITHUB_ISSUE_URL_BUDGET_WINDOWS, build_prefilled_github_issue_url,
    build_prefilled_github_issue_url_with_budget, describe_filter_summary, format_bundle_json,
    format_bundle_json_with_extras, format_bundle_markdown, format_bundle_markdown_with_extras,
    format_single_error_markdown, format_utc_timestamp, merge_error_log_sources,
    redact_diagnostic_text, save_diagnostic_report_to_dir, save_diagnostic_report_to_path,
};
pub use gitops_pr::{
    GitOpsDiffLineStats, PROTECTED_GIT_BRANCHES, compute_diff_line_stats, execute_gitops_pr,
    orchestrate_optimization_plan, preview_gitops_pr, validate_gitops_branch_name,
    validate_repo_and_relative_file,
};
pub use hubble_bridge::{
    HUBBLE_BATCH_INTERVAL, HUBBLE_DROP_SURGE_MIN_DROPS, HUBBLE_DROP_SURGE_RATIO_THRESHOLD,
    HubbleAnomalySummary, HubbleBridgeHandle, build_hubble_batch_from_records,
    build_hubble_observe_args, probe_hubble_cli_path, probe_hubble_cli_path_async,
    spawn_hubble_flow_bridge, summarize_hubble_anomalies,
};
pub use k8s_ro_proxy::{
    ClusterSessionUpstream, K8sReadOnlyProxyConfig, K8sReadOnlyProxyHandle, K8sReadOnlyUpstream,
    MAX_RO_PROXY_AUDIT_ENTRIES, MAX_RO_PROXY_AUDIT_PATH_CHARS, RoProxyAuditEntry,
    SharedRoProxyAuditSink, redact_ro_proxy_response_with_count, sanitize_ro_proxy_audit_path,
    validate_ro_proxy_request,
};
pub use local_clusters::{
    ContainerRuntimeStatus, MAX_LOCAL_CLUSTER_WORKERS, build_local_cluster_command,
    managed_local_kubeconfig_path, probe_container_runtimes, probe_local_cluster_providers,
    run_local_cluster_action, validate_local_cluster_action, validate_local_cluster_name,
};
pub use mcp::{
    LocalMcpServer, McpDataSource, StaticMcpDataSource, dispatch_jsonrpc_message, serve_mcp_stdio,
    serve_mcp_stdio_sync,
};
pub use mock::MockCoreBackend;
pub use mock_seed::{DEV_CLUSTER_ID, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
pub use opencost::{
    IN_CLUSTER_OPENCOST_CANDIDATES, OpenCostDetailedAllocation,
    build_k8s_service_proxy_opencost_path, build_opencost_allocation_url,
    estimate_local_allocations, fetch_opencost_allocations, parse_k8s_proxy_opencost_response,
    parse_opencost_allocation_details_json, parse_opencost_allocation_json,
};
pub use otlp_receiver::{
    DEFAULT_OTLP_IO_TIMEOUT, MAX_OTLP_BODY_BYTES, MAX_OTLP_CONNECTIONS, OTLP_BIND_ADDR,
    OtlpLocalReceiver, OtlpTraceRing,
};
pub use plugins::{
    DEFAULT_PLUGIN_TIMEOUT, PluginContext, builtin_fallback_plugins, execute_plugin_action,
    expand_plugin_arg, load_plugins, load_plugins_with_builtins, save_plugins,
    truncate_plugin_output, validate_plugin,
};
pub use presets::{
    contains_forbidden_secret_fields, export_workspace_preset, import_workspace_preset,
    import_workspace_preset_with_options, sanitize_url_template,
};
pub use real::RealCoreBackend;
pub use real_helpers::{
    apply_watch_batch_to_snapshot, catalog_for_config, compute_used_by_refs,
    decoded_secret_entries_to_event_fields, format_resource_export, format_rfc3339_utc,
    redact_helm_release_detail, redact_snapshot_for_storage,
    secret_entries_to_base64_updates_and_removals, strip_leading_rfc3339_timestamp,
};
pub use runtime_sec::{
    DEFAULT_FALCO_WEBHOOK_IO_TIMEOUT, FALCO_WEBHOOK_BIND_ADDR, FalcoWebhookReceiver,
    MAX_FALCO_WEBHOOK_BODY_BYTES, MAX_FALCO_WEBHOOK_CONNECTIONS, RuntimeAgentPodStatus,
    RuntimeAlertGroupSummary, RuntimeAlertRing, aggregate_runtime_alerts,
    build_runtime_security_report, detect_runtime_agent_pods,
};
pub use safety::{
    BreakGlassStore, ConfirmationLevel, ImpersonationStore, MountedCaseReplay, MutationAction,
    REDACTED_MARKER, ReplayStore, SafetyGuard,
};
pub use security::{
    TRIVY_NOT_INSTALLED_CODE, extract_trivy_operator_reports, parse_security_severity,
    parse_trivy_cli_json, parse_trivy_operator_crd, run_trivy_cli_scan,
    run_trivy_cli_scan_with_mode,
};
pub use team_sync::{
    TEAM_SPACE_PAYLOAD_SCHEMA_VERSION, TeamSyncSectionItemDiff, apply_team_payload_locally,
    build_sanitized_team_payload, compute_payload_diff_item_details, compute_payload_diff_sections,
    envelope_sha256_hex, fetch_remote_envelope, has_sync_conflict, list_team_sync_spaces,
    open_team_payload, preview_team_sync_diff, pull_team_sync_space, push_team_sync_space,
    push_team_sync_space_with_iterations, resolve_team_sync_conflict,
    resolve_team_sync_conflict_with_iterations, resolve_team_sync_passphrase,
    sanitize_cluster_workspaces, seal_team_payload, seal_team_payload_with_iterations,
    store_team_sync_secrets, team_sync_backend_secret_keychain_ref,
    team_sync_passphrase_keychain_ref, verify_payload_contains_no_secrets, write_remote_envelope,
};
pub use traffic_intercept::{
    TrafficInterceptToolCompat, build_mirror_d_config_json, check_intercept_target_readiness,
    classify_intercept_tool_compat, preview_traffic_intercept, probe_traffic_intercept_tools,
    probe_traffic_intercept_tools_with_compat, validate_traffic_intercept_spec,
    write_temp_intercept_config,
};
pub use updater::{
    ConditionalReleaseFetch, UpdateEngine, UpdateInstallPlan, build_active_sessions_warning,
    build_active_sessions_warning_with_dirty, check_free_disk_space_for_update,
    check_github_release_cached_with, evaluate_macos_signing_warning, extract_url_basename,
    host_dist_target_triple, inspect_macos_signing_warning_with, interpret_github_http_response,
    is_newer_version, parse_github_releases_json_for_channel, plan_update_install,
    read_trampoline_log_tail, resolve_update_target_binary, resolve_updater_proxy_url,
    select_bundle_asset, select_checksum_url, select_minisig_url, sha256_file,
    strip_release_install_boilerplate, strip_v_prefix,
};
pub use wasm_abi::{
    CLUSTIVO_WASM_ABI_VERSION, LoadedWasmExtension, MAX_WASM_ABI_DESCRIPTOR_BYTES,
    MAX_WASM_MODULE_BYTES, WASM_ABI_V1_CUSTOM_SECTION, WASM_BINARY_VERSION_1, WASM_MAGIC,
    WasmBinaryInfo, WasmCapability, WasmExtensionManifest, discover_wasm_extension_summaries,
    discover_wasm_extensions, encode_wasm_with_abi_v1_descriptor, load_wasm_extension_dir,
    loaded_extension_to_summary, parse_extension_manifest_toml, verify_wasm_binary_header,
};
pub use wasm_registry::{
    MAX_WASM_DISPATCH_INPUT_BYTES, MAX_WASM_DISPATCH_OUTPUT_BYTES, WasmExtensionRunStats,
    all_wasm_extension_run_stats, dispatch_wasm_extension_readonly, install_wasm_extension,
    list_wasm_extension_summaries, remove_wasm_extension, set_wasm_extension_enabled,
    validate_wasm_extension_id, wasm_extension_last_run_stats,
};
pub use web_assets::{
    APP_CSS, APP_JS, INDEX_HTML, MAX_WEB_ASSETS_TOTAL_BYTES, total_web_assets_bytes,
};
pub use web_server::{
    CidrNet, DEFAULT_WEB_IO_TIMEOUT, MAX_WEB_CONCURRENT_CONNECTIONS, MAX_WEB_HEADER_BYTES,
    MAX_WEB_REQUEST_BODY_BYTES, MIN_REMOTE_BEARER_TOKEN_LEN, RustlsServerStream, WebConsoleServer,
    ip_matches_trusted_cidrs, is_allowed_web_host, load_rustls_server_config,
    validate_web_server_config,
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

/// Thread-safe callback invoked for asynchronous background push events (live Falco webhook
/// alerts, Break-Glass auto-relock, detached port-forward transitions) (`BUG-P5-23`).
pub type BackgroundEventObserver = Arc<dyn Fn(&CoreEvent) + Send + Sync>;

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

    /// Registers an optional event observer callback for asynchronous background push events
    /// (such as live Falco webhook alerts and Break-Glass auto-relock notifications) when running
    /// in standalone desktop mode (`BUG-P5-23`).
    fn set_background_event_observer(&self, _observer: Option<BackgroundEventObserver>) {}
}
