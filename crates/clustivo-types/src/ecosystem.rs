//! Ecosystem integration DTOs: Cloud Import Wizards (EKS/AKS/GKE), SSH config & VS Code/Coder
//! host discovery, declarative action plugins (`plugins.toml`), sanitized workspace preset bundles,
//! opt-in "Ask First" AI Agent streaming/approval, and opt-in localhost read-only MCP status.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{AiProviderKind, ExternalLinkTemplate, KeymapEntry};
use crate::identity::ClusterId;
use crate::intelligence::PolicyPack;
use crate::metrics::SavedPromQlSnippet;
use crate::ops::AppProject;
use crate::sanitizer::{PodTriageCard, SanitizerFinding};

/// Managed cloud Kubernetes provider supported by local CLI import wizards (`F-01.10`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProviderKind {
    #[default]
    AwsEks,
    AzureAks,
    GcpGke,
}

/// Cluster discovered via local `aws`/`az`/`gcloud` CLI without storing cloud credentials (`F-01.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCloudCluster {
    pub provider: CloudProviderKind,
    pub name: String,
    pub region: String,
    /// AWS Account/Profile, Azure Subscription/ResourceGroup, or GCP Project ID.
    pub account_or_project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub already_imported: bool,
    #[serde(default)]
    pub import_command_hint: String,
}

/// Origin of a discovered SSH bastion / jump host entry (`F-01.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshConfigHostSource {
    #[default]
    UserSshConfig,
    IncludedConfig,
    VsCodeRemoteSsh,
    Coder,
}

/// Read-only SSH host entry parsed from `~/.ssh/config`, `Include` directives, VS Code Remote-SSH,
/// or Coder (`F-01.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfigHost {
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    pub source: SshConfigHostSource,
    pub source_path: String,
}

/// Scope where a declarative action plugin appears (`F-15.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginScope {
    Global,
    Cluster,
    Namespace,
    #[default]
    Resource,
}

/// Declarative action plugin loaded from `plugins.toml` (`F-15.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginActionDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    #[serde(default)]
    pub scope: PluginScope,
    /// Target resource kinds/plurals (empty = all kinds in scope).
    #[serde(default)]
    pub kinds: Vec<String>,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub background: bool,
    /// Explicit opt-in marking a plugin safe to run when `SafetyGuard` Read-Only mode is active.
    #[serde(default)]
    pub read_only_safe: bool,
}

/// Output produced by running a declarative action plugin (`F-15.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginExecutionResult {
    pub plugin_id: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

/// Git-friendly sanitized workspace bundle for team sharing without SaaS or secrets (`F-16.4`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkspacePresetBundle {
    pub schema_version: u32,
    pub name: String,
    pub exported_at_epoch_ms: i64,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub custom_label_columns: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub external_links: Vec<ExternalLinkTemplate>,
    #[serde(default)]
    pub promql_snippets: Vec<SavedPromQlSnippet>,
    #[serde(default)]
    pub plugins: Vec<PluginActionDef>,
    #[serde(default)]
    pub policy_packs: Vec<PolicyPack>,
    #[serde(default)]
    pub app_projects: Vec<AppProject>,
    #[serde(default)]
    pub keymaps: Vec<KeymapEntry>,
    /// Always `true` on export: confirms tokens, credentials, and kubeconfig paths were stripped.
    #[serde(default = "default_true")]
    pub sanitized: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for WorkspacePresetBundle {
    fn default() -> Self {
        Self {
            schema_version: 1,
            name: String::new(),
            exported_at_epoch_ms: 0,
            aliases: BTreeMap::new(),
            custom_label_columns: BTreeMap::new(),
            external_links: Vec::new(),
            promql_snippets: Vec::new(),
            plugins: Vec::new(),
            policy_packs: Vec::new(),
            app_projects: Vec::new(),
            keymaps: Vec::new(),
            sanitized: true,
        }
    }
}

/// Unique identifier for an opt-in AI troubleshooting session (`F-15.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AiSessionId(pub String);

impl AiSessionId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

/// Discovered local ACP CLI or configured BYOK/Ollama AI agent (`F-15.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiAgentInfo {
    pub id: String,
    pub name: String,
    pub provider: AiProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Pending AI-proposed mutation gated behind explicit human `Approve` / `Deny` review (`F-15.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiActionProposal {
    pub proposal_id: String,
    pub session_id: AiSessionId,
    pub cluster_id: ClusterId,
    pub title: String,
    pub description: String,
    pub command_preview: String,
    /// Secret-redacted YAML/text before the proposed change.
    pub redacted_diff_before: String,
    /// Secret-redacted YAML/text after the proposed change.
    pub redacted_diff_after: String,
    pub risk_tier: String,
}

/// Streaming event emitted by the opt-in "Ask First" AI Agent Panel (`F-15.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum AiEvent {
    TextDelta {
        session_id: AiSessionId,
        text: String,
    },
    ToolCallNotice {
        session_id: AiSessionId,
        tool_name: String,
        summary: String,
    },
    ApprovalRequired(AiActionProposal),
    ActionApproved {
        proposal_id: String,
        result_summary: String,
    },
    ActionDenied {
        proposal_id: String,
    },
    Completed {
        session_id: AiSessionId,
        summary: String,
    },
    Error {
        session_id: AiSessionId,
        message: String,
    },
}

/// Live runtime status of the opt-in localhost read-only MCP server (`F-15.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerState {
    pub running: bool,
    pub bind_address: String,
    pub port: u16,
    pub read_only: bool,
    pub active_clients: u32,
    pub request_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Summary of a discovered sandboxed WASM extension under `<config_dir>/extensions/` (`F-15.4`, `F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExtensionSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub abi_version: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub entrypoint_wasm: String,
    #[serde(default)]
    pub wasm_bytes: usize,
    #[serde(default)]
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub sha256_hex: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub signature_verified: bool,
    #[serde(default)]
    pub has_abi_v1_descriptor: bool,
}

/// Token-budgeted, secret-redacted diagnostic bundle assembled purely in-memory by
/// `clustivo-analysis::ai_bundle` for AI Agent troubleshooting and MCP `get_diagnostic_bundle`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiDiagnosticBundle {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_version: Option<String>,
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<PodTriageCard>,
    #[serde(default)]
    pub owner_chain: Vec<String>,
    #[serde(default)]
    pub related_refs: Vec<String>,
    #[serde(default)]
    pub warning_events: Vec<String>,
    #[serde(default)]
    pub current_logs: Vec<String>,
    #[serde(default)]
    pub previous_logs: Vec<String>,
    #[serde(default)]
    pub sanitizer_findings: Vec<SanitizerFinding>,
    #[serde(default)]
    pub rendered_markdown: String,
    #[serde(default)]
    pub byte_len: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default = "default_true")]
    pub secrets_redacted: bool,
}

/// Secret-free audit entry recorded by the AI read-only Kubernetes proxy (`UPG-3`).
///
/// Never stores query strings, fragments, headers, bearer tokens, or response bodies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoProxyAuditEntryDto {
    pub timestamp_epoch_ms: i64,
    pub method: String,
    pub path: String,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub status_or_reason: String,
    #[serde(default)]
    pub redacted_count: u32,
}

/// Aggregated audit counters and recent entries for the AI RO Proxy Audit Strip (`UPG-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoProxyAuditSummary {
    pub total_requests: u64,
    pub allowed_count: u64,
    pub blocked_403_count: u64,
    pub blocked_406_count: u64,
    pub total_redacted_fields: u64,
    #[serde(default)]
    pub recent_entries: Vec<RoProxyAuditEntryDto>,
}
