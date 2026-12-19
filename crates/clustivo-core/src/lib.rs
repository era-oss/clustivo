//! Layer 2 UI-agnostic async orchestrator (`CoreBackend`, `SafetyGuard`, `RealCoreBackend`,
//! rich deterministic `MockCoreBackend`, and modular Layer 2 engines for Plugins, Security/Trivy,
//! Cloud Wizards, Workspace Presets, OpenCost, Ask-First AI/ACP, Loopback Read-Only MCP, and
//! lightweight WASM Extension ABI validation).

pub mod ai_acp;
pub mod cloud_wizards;
mod http_local;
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
pub mod wasm_abi;

use async_trait::async_trait;
use clustivo_platform::StandardPaths;
use clustivo_types::{AppConfig, AppError, CoreCommand, CoreEvent, PlatformProfile};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use ai_acp::{
    AiApprovalStore, AiPromptOutcome, PendingAiProposal, build_redacted_ai_context,
    create_scoped_agent_kubeconfig, discover_ai_agents, outcome_to_events, run_ai_prompt,
};
pub use cloud_wizards::{
    build_import_command_args, discover_cloud_clusters, import_cloud_cluster_non_destructive,
    parse_aks_clusters_json, parse_eks_clusters_json, parse_gke_clusters_json,
};
pub use mcp::{LocalMcpServer, McpDataSource, StaticMcpDataSource, dispatch_jsonrpc_message};
pub use mock::MockCoreBackend;
pub use mock_seed::{DEV_CLUSTER_ID, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
pub use opencost::{
    estimate_local_allocations, fetch_opencost_allocations, parse_opencost_allocation_json,
};
pub use plugins::{
    DEFAULT_PLUGIN_TIMEOUT, PluginContext, execute_plugin_action, expand_plugin_arg, load_plugins,
    save_plugins, validate_plugin,
};
pub use presets::{
    contains_forbidden_secret_fields, export_workspace_preset, import_workspace_preset,
    sanitize_url_template,
};
pub use real::RealCoreBackend;
pub use safety::{ConfirmationLevel, MutationAction, REDACTED_MARKER, SafetyGuard};
pub use security::{
    TRIVY_NOT_INSTALLED_CODE, extract_trivy_operator_reports, parse_security_severity,
    parse_trivy_cli_json, parse_trivy_operator_crd, run_trivy_cli_scan,
};
pub use wasm_abi::{
    CLUSTIVO_WASM_ABI_VERSION, LoadedWasmExtension, MAX_WASM_MODULE_BYTES, WASM_BINARY_VERSION_1,
    WASM_MAGIC, WasmBinaryInfo, WasmCapability, WasmExtensionManifest, discover_wasm_extensions,
    load_wasm_extension_dir, parse_extension_manifest_toml, verify_wasm_binary_header,
};

/// UI-agnostic async execution contract implemented by [`RealCoreBackend`] and [`MockCoreBackend`].
#[async_trait]
pub trait CoreBackend: Send + Sync {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError>;

    fn profile(&self) -> PlatformProfile;
    fn config(&self) -> AppConfig;
    fn paths(&self) -> StandardPaths;
}
