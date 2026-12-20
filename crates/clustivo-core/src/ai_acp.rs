//! Opt-in "Ask First" AI Agent Panel engine (`F-15.2`):
//! - Auto-discovers local ACP CLI agents on `PATH` (`claude`, `codex`, `gemini`, `aider`, `ollama`).
//! - Supports BYOK OpenAI-compatible & local Ollama HTTP endpoints (API keys fetched strictly
//!   from `KeychainBackend`, never stored in TOML or passed on process `argv`).
//! - Mandatory Secret redaction (`SafetyGuard::redact_json_secrets` / `redact_yaml_secrets` /
//!   `redact_text_secrets`) before ANY context leaves the process.
//! - Strict "Ask First" Approval Gate: proposed cluster mutations NEVER execute silently; they
//!   are parked as [`PendingAiProposal`] entries emitting `AiEvent::ApprovalRequired` until an
//!   explicit `ApproveAiAction` (which still enforces [`SafetyGuard`]) or `DenyAiAction`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, resolve_os_home_dir};
use clustivo_terminal::{
    EphemeralKubeconfigAuth, EphemeralKubeconfigGuard, EphemeralKubeconfigSpec,
};
use clustivo_types::{
    AiActionProposal, AiAgentInfo, AiConfig, AiEvent, AiProviderKind, AiSessionId, AppError,
    ClusterId, ClusterSnapshot, CoreCommand, ErrorKind, ObjectKey,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http_local::{http_request, is_loopback_http_url};
use crate::safety::SafetyGuard;

const AI_HTTP_TIMEOUT: Duration = Duration::from_secs(45);
/// Maximum number of pending AI approval proposals retained concurrently (`CONC-23`).
pub const MAX_PENDING_AI_PROPOSALS: usize = 64;
/// Maximum lifetime of an unacted AI approval proposal (`CONC-23`).
pub const AI_PROPOSAL_TTL: Duration = Duration::from_secs(15 * 60);
static PROPOSAL_SEQ: AtomicU64 = AtomicU64::new(1);

const ANTHROPIC_API_VERSION: &str = "2023-06-01";

/// Known local CLI coding / troubleshooting agents probed read-only on `PATH` and common
/// user-managed binary directories (`~/.local/bin`, `~/.bun/bin`, Homebrew, nvm/fnm) (`T3-38`).
const KNOWN_ACP_CLI_BINARIES: &[(&str, &str, AiProviderKind)] = &[
    ("claude", "Claude Code (ACP CLI)", AiProviderKind::AcpCli),
    ("codex", "Codex CLI (CLI adapter)", AiProviderKind::AcpCli),
    ("gemini", "Gemini CLI (CLI adapter)", AiProviderKind::AcpCli),
    ("aider", "Aider (CLI adapter)", AiProviderKind::AcpCli),
    ("opencode", "OpenCode (ACP CLI)", AiProviderKind::AcpCli),
    ("ollama", "Ollama (Local LLM)", AiProviderKind::Ollama),
];

/// Pending AI-proposed action awaiting human review (`ApproveAiAction` / `DenyAiAction`).
#[derive(Clone, Debug)]
pub struct PendingAiProposal {
    pub proposal: AiActionProposal,
    /// Concrete `CoreCommand` executed ONLY after explicit approval + `SafetyGuard` verification.
    pub command: Option<CoreCommand>,
}

impl PendingAiProposal {
    /// Propagates an explicit human-typed `confirmation_name` onto the inner mutating
    /// [`CoreCommand`] before dispatching through `SafetyGuard` (`T3-25`).
    #[must_use]
    pub fn with_confirmation_name(mut self, confirmation_name: Option<String>) -> Self {
        attach_confirmation_name(&mut self, confirmation_name);
        self
    }
}

/// Propagates an explicit human-typed `confirmation_name` onto a [`PendingAiProposal`]'s
/// underlying [`CoreCommand`] so Production high-risk deletions/mutations satisfy `SafetyGuard` (`T3-25`).
pub fn attach_confirmation_name(
    proposal: &mut PendingAiProposal,
    confirmation_name: Option<String>,
) {
    let Some(ref mut cmd) = proposal.command else {
        return;
    };
    let clean = confirmation_name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    match cmd {
        CoreCommand::DeleteResource {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::ForceFinalize {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::ApplyYaml {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::DrainNode {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::HelmUninstall {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::DeleteOrphanedResources {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::ResizePodInPlace {
            confirmation_name: slot,
            ..
        }
        | CoreCommand::UpdatePvcVolumeAttributesClass {
            confirmation_name: slot,
            ..
        } => {
            *slot = clean;
        }
        _ => {}
    }
}

#[derive(Clone, Debug)]
struct StoredAiProposal {
    entry: PendingAiProposal,
    inserted_at: Instant,
    seq: u64,
}

/// Thread-safe registry of pending AI mutation proposals enforcing the "Ask First" diff gate.
///
/// Bounded to `max_entries` (default [`MAX_PENDING_AI_PROPOSALS`]) and `ttl` (default
/// [`AI_PROPOSAL_TTL`]) so unacted proposals cannot accumulate without bound (`CONC-23`).
#[derive(Debug)]
pub struct AiApprovalStore {
    pending: RwLock<BTreeMap<String, StoredAiProposal>>,
    max_entries: usize,
    ttl: Duration,
    seq: AtomicU64,
}

impl Default for AiApprovalStore {
    fn default() -> Self {
        Self::with_limits(MAX_PENDING_AI_PROPOSALS, AI_PROPOSAL_TTL)
    }
}

impl AiApprovalStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a bounded approval store with custom capacity and TTL limits (used by tests).
    #[must_use]
    pub fn with_limits(max_entries: usize, ttl: Duration) -> Self {
        Self {
            pending: RwLock::new(BTreeMap::new()),
            max_entries: max_entries.max(1),
            ttl,
            seq: AtomicU64::new(1),
        }
    }

    fn is_expired(&self, inserted_at: Instant, now: Instant) -> bool {
        now.saturating_duration_since(inserted_at) >= self.ttl
    }

    fn insert_at(&self, mut entry: PendingAiProposal, now: Instant) -> AiActionProposal {
        entry.proposal.redacted_diff_before =
            SafetyGuard::redact_text_secrets(&entry.proposal.redacted_diff_before);
        entry.proposal.redacted_diff_after =
            SafetyGuard::redact_text_secrets(&entry.proposal.redacted_diff_after);
        entry.proposal.command_preview =
            SafetyGuard::redact_text_secrets(&entry.proposal.command_preview);
        let proposal = entry.proposal.clone();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.pending.write() {
            guard.retain(|_, stored| !self.is_expired(stored.inserted_at, now));
            guard.insert(
                proposal.proposal_id.clone(),
                StoredAiProposal {
                    entry,
                    inserted_at: now,
                    seq,
                },
            );
            while guard.len() > self.max_entries {
                let oldest_key = guard
                    .iter()
                    .min_by_key(|(_, stored)| (stored.inserted_at, stored.seq))
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest_key {
                    guard.remove(&k);
                } else {
                    break;
                }
            }
        }
        proposal
    }

    /// Parks a secret-redacted proposal awaiting human approval, evicting expired and excess
    /// oldest proposals.
    pub fn insert(&self, entry: PendingAiProposal) -> AiActionProposal {
        self.insert_at(entry, Instant::now())
    }

    /// Peeks at a non-expired pending proposal without removing it from the store so failed
    /// `SafetyGuard` or confirmation checks never destroy the proposal (`BUG-19`).
    #[must_use]
    pub fn get(&self, proposal_id: &str) -> Option<PendingAiProposal> {
        let now = Instant::now();
        self.pending.read().ok().and_then(|guard| {
            guard
                .get(proposal_id)
                .filter(|stored| !self.is_expired(stored.inserted_at, now))
                .map(|stored| stored.entry.clone())
        })
    }

    /// Removes and returns a non-expired pending proposal for execution after explicit human
    /// approval.
    pub fn take(&self, proposal_id: &str) -> Option<PendingAiProposal> {
        let now = Instant::now();
        self.pending.write().ok().and_then(|mut guard| {
            guard.retain(|_, stored| !self.is_expired(stored.inserted_at, now));
            guard.remove(proposal_id).map(|stored| stored.entry)
        })
    }

    /// Returns a snapshot of currently pending, non-expired proposals (useful for tests/diagnostics).
    #[must_use]
    pub fn list_pending(&self) -> Vec<AiActionProposal> {
        let now = Instant::now();
        self.pending
            .read()
            .ok()
            .map(|g| {
                g.values()
                    .filter(|stored| !self.is_expired(stored.inserted_at, now))
                    .map(|stored| stored.entry.proposal.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Auto-discovers installed local ACP CLI agents and configured BYOK/Ollama providers without
/// executing external network calls. Searches `PATH` plus common user binary directories
/// (`~/.local/bin`, `~/.bun/bin`, Homebrew, nvm/fnm) (`T3-38`).
pub async fn discover_ai_agents(config: &AiConfig) -> Vec<AiAgentInfo> {
    let search_path = if cfg!(target_os = "macos") {
        resolve_login_shell_path()
            .await
            .or_else(|| std::env::var("PATH").ok())
            .unwrap_or_default()
    } else {
        std::env::var("PATH").unwrap_or_default()
    };
    let extra_dirs = expanded_ai_cli_search_dirs(resolve_os_home_dir().as_deref());

    let mut agents = Vec::new();
    for (bin, display_name, provider) in KNOWN_ACP_CLI_BINARIES {
        let found = find_executable_in_path_and_dirs(bin, &search_path, &extra_dirs);
        agents.push(AiAgentInfo {
            id: (*bin).to_owned(),
            name: (*display_name).to_owned(),
            provider: *provider,
            binary_path: found.as_ref().map(|p| p.display().to_string()),
            available: found.is_some(),
            version: None,
        });
    }

    if let Some(ref endpoint) = config.endpoint_url
        && !endpoint.trim().is_empty()
    {
        agents.push(AiAgentInfo {
            id: "byok-http".to_owned(),
            name: format!(
                "BYOK ({})",
                config.model.as_deref().unwrap_or("configured-model")
            ),
            provider: config.provider,
            binary_path: Some(endpoint.clone()),
            available: true,
            version: None,
        });
    }

    agents
}

/// Builds a strictly secret-redacted diagnostic context payload for an AI troubleshooting prompt.
///
/// Unconditionally redacts Kubernetes `Secret` payloads and scrubs bearer tokens / API keys.
#[must_use]
pub fn build_redacted_ai_context(
    cluster_id: Option<&ClusterId>,
    snapshot: Option<&ClusterSnapshot>,
    context_key: Option<&ObjectKey>,
    allowed_namespaces: &[String],
) -> String {
    let mut parts = Vec::new();
    if let Some(cid) = cluster_id {
        parts.push(format!("cluster_id: {cid}"));
    }
    if let Some(snap) = snapshot {
        if let Some(ref ver) = snap.server_version {
            parts.push(format!("k8s_version: {ver}"));
        }
        if let Some(key) = context_key {
            let ns_allowed = allowed_namespaces.is_empty()
                || key
                    .namespace
                    .as_ref()
                    .is_some_and(|ns| allowed_namespaces.iter().any(|a| a == ns));
            if ns_allowed {
                if let Some(rec) = snap
                    .resources_by_kind
                    .get(&key.kind.canonical_key())
                    .and_then(|rows| {
                        rows.iter().find(|r| {
                            r.key.uid == key.uid
                                || (r.key.name == key.name && r.key.namespace == key.namespace)
                        })
                    })
                {
                    let safe_json = rec
                        .summary_json
                        .as_ref()
                        .map(SafetyGuard::redact_json_secrets)
                        .unwrap_or_else(|| {
                            json!({
                                "kind": rec.key.kind.kind,
                                "name": rec.key.name,
                                "namespace": rec.key.namespace,
                                "phase": rec.status_phase,
                            })
                        });
                    parts.push(format!("target_object:\n{safe_json}"));
                }
            } else {
                parts.push("target_object: [excluded by allowed_namespaces policy]".to_owned());
            }
        }
    }
    SafetyGuard::redact_text_secrets(&parts.join("\n"))
}

/// Generates an isolated, read-only-scoped ephemeral kubeconfig for a local ACP CLI agent
/// (never pointing at the user's writable `~/.kube/config`).
pub fn create_scoped_agent_kubeconfig(
    cluster_id: &ClusterId,
    server_url: &str,
    ca_data_b64: Option<String>,
    namespace: Option<String>,
) -> Result<EphemeralKubeconfigGuard, AppError> {
    create_scoped_agent_kubeconfig_with_auth(
        cluster_id,
        server_url,
        ca_data_b64,
        namespace,
        false,
        &EphemeralKubeconfigAuth::default(),
    )
}

/// Generates an isolated single-context ephemeral kubeconfig for a local ACP CLI agent,
/// preserving full cluster auth credentials (`token`, `tokenFile`, client certs/keys, TLS flags,
/// and `exec` plugins) via [`EphemeralKubeconfigGuard::for_context_with_auth`] (`T3-25`).
pub fn create_scoped_agent_kubeconfig_with_auth(
    cluster_id: &ClusterId,
    server_url: &str,
    ca_data_b64: Option<String>,
    namespace: Option<String>,
    insecure_skip_tls_verify: bool,
    auth: &EphemeralKubeconfigAuth,
) -> Result<EphemeralKubeconfigGuard, AppError> {
    let spec = EphemeralKubeconfigSpec {
        context_name: format!("clustivo-ai-ro-{}", cluster_id.0),
        cluster_name: Some(cluster_id.0.clone()),
        server: server_url.to_owned(),
        namespace,
        ca_data_b64,
        insecure_skip_tls_verify,
        client_cert_data_b64: auth.client_certificate_data.clone(),
        client_key_data_b64: auth.client_key_data.clone(),
        token: auth.token.clone(),
    };
    EphemeralKubeconfigGuard::for_context_with_auth(&spec, auth)
}

/// Output produced by [`run_ai_prompt`]: human-facing response text plus an optional pending
/// mutation proposal (NEVER executed until approved).
#[derive(Clone, Debug)]
pub struct AiPromptOutcome {
    pub response_text: String,
    pub tool_notice: Option<(String, String)>,
    pub pending_proposal: Option<PendingAiProposal>,
}

/// Executes an opt-in AI troubleshooting prompt with strict Secret redaction and "Ask First"
/// mutation gating, resolving any OS Keychain secret via `spawn_blocking` (`CONC-14`).
#[allow(clippy::too_many_arguments)]
pub async fn run_ai_prompt_with_keychain_arc(
    session_id: &AiSessionId,
    agent_id: &str,
    prompt: &str,
    cluster_id: Option<&ClusterId>,
    snapshot: Option<&ClusterSnapshot>,
    context_key: Option<&ObjectKey>,
    ai_config: &AiConfig,
    keychain: Arc<dyn KeychainBackend>,
    scoped_kubeconfig: Option<&EphemeralKubeconfigGuard>,
) -> Result<AiPromptOutcome, AppError> {
    let needs_keychain_key = matches!(ai_config.provider, AiProviderKind::Anthropic)
        || (matches!(ai_config.provider, AiProviderKind::OpenAiCompatible)
            && ai_config
                .endpoint_url
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty()));
    let preloaded_api_key =
        if needs_keychain_key && let Some(kref) = ai_config.keychain_api_key_ref.clone() {
            tokio::task::spawn_blocking(move || {
                keychain
                    .get_secret(CLUSTIVO_KEYCHAIN_SERVICE, &kref)
                    .ok()
                    .flatten()
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };
    run_ai_prompt_inner(
        session_id,
        agent_id,
        prompt,
        cluster_id,
        snapshot,
        context_key,
        ai_config,
        preloaded_api_key,
        scoped_kubeconfig,
    )
    .await
}

/// Executes an opt-in AI troubleshooting prompt with strict Secret redaction and "Ask First"
/// mutation gating.
#[allow(clippy::too_many_arguments)]
pub async fn run_ai_prompt(
    session_id: &AiSessionId,
    agent_id: &str,
    prompt: &str,
    cluster_id: Option<&ClusterId>,
    snapshot: Option<&ClusterSnapshot>,
    context_key: Option<&ObjectKey>,
    ai_config: &AiConfig,
    keychain: &dyn KeychainBackend,
    scoped_kubeconfig: Option<&EphemeralKubeconfigGuard>,
) -> Result<AiPromptOutcome, AppError> {
    let needs_keychain_key = matches!(ai_config.provider, AiProviderKind::Anthropic)
        || (matches!(ai_config.provider, AiProviderKind::OpenAiCompatible)
            && ai_config
                .endpoint_url
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty()));
    let preloaded_api_key = if needs_keychain_key {
        ai_config
            .keychain_api_key_ref
            .as_deref()
            .and_then(|kref| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, kref).ok())
            .flatten()
    } else {
        None
    };
    run_ai_prompt_inner(
        session_id,
        agent_id,
        prompt,
        cluster_id,
        snapshot,
        context_key,
        ai_config,
        preloaded_api_key,
        scoped_kubeconfig,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_ai_prompt_inner(
    session_id: &AiSessionId,
    agent_id: &str,
    prompt: &str,
    cluster_id: Option<&ClusterId>,
    snapshot: Option<&ClusterSnapshot>,
    context_key: Option<&ObjectKey>,
    ai_config: &AiConfig,
    preloaded_api_key: Option<String>,
    scoped_kubeconfig: Option<&EphemeralKubeconfigGuard>,
) -> Result<AiPromptOutcome, AppError> {
    if !ai_config.enabled {
        return Err(AppError::new(
            ErrorKind::Unsupported,
            "AI Agent Panel is disabled by default; enable `ai_config.enabled` in Settings to opt in",
        ));
    }

    let safe_prompt = SafetyGuard::redact_text_secrets(prompt);
    let safe_context = build_redacted_ai_context(
        cluster_id,
        snapshot,
        context_key,
        &ai_config.allowed_namespaces,
    );

    // Check if the prompt asks for a cluster mutation -> always produce an Ask-First proposal!
    let proposed_mutation = detect_requested_mutation_proposal(
        session_id,
        &safe_prompt,
        cluster_id,
        context_key,
        snapshot,
    );

    // Route explicitly by selected `agent_id` first (`BUG-20`):
    // - `"byok-http"` always dispatches to the configured HTTP provider (OpenAI-compatible /
    //   Anthropic / Ollama), even when `ai_config.provider` is still `AcpCli`.
    // - Known local ACP CLI IDs (`claude`/`codex`/`gemini`/`opencode`/`aider`) always dispatch
    //   to `call_local_acp_cli`, even when `ai_config.provider` is set to an HTTP provider.
    let trimmed_agent = agent_id.trim();
    let provider_text = match trimmed_agent {
        "claude" | "codex" | "gemini" | "opencode" | "aider" => {
            call_local_acp_cli(
                trimmed_agent,
                ai_config.model.as_deref(),
                &safe_prompt,
                &safe_context,
                scoped_kubeconfig,
            )
            .await
        }
        "byok-http" => match ai_config.provider {
            AiProviderKind::Anthropic => {
                let endpoint = ai_config
                    .endpoint_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://api.anthropic.com");
                let model = ai_config
                    .model
                    .as_deref()
                    .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("default"))
                    .unwrap_or("claude-3-5-sonnet-latest");
                call_anthropic_messages(
                    endpoint,
                    model,
                    preloaded_api_key.as_deref(),
                    ai_config.allow_insecure_http,
                    &safe_prompt,
                    &safe_context,
                )
                .await
            }
            AiProviderKind::Ollama => {
                let base = ai_config
                    .endpoint_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("http://127.0.0.1:11434");
                let model = ai_config
                    .model
                    .as_deref()
                    .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("default"))
                    .unwrap_or("llama3.2");
                call_ollama_generate(base, model, &safe_prompt, &safe_context).await
            }
            AiProviderKind::OpenAiCompatible | AiProviderKind::AcpCli => {
                if let Some(ref endpoint) = ai_config.endpoint_url
                    && !endpoint.trim().is_empty()
                {
                    let api_key = preloaded_api_key;
                    let model = ai_config
                        .model
                        .as_deref()
                        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("default"))
                        .unwrap_or("gpt-4o-mini");
                    call_openai_compatible(
                        endpoint,
                        model,
                        api_key.as_deref(),
                        ai_config.allow_insecure_http,
                        &safe_prompt,
                        &safe_context,
                    )
                    .await
                } else {
                    Err(AppError::config(
                        "BYOK AI provider requires `ai_config.endpoint_url`",
                    ))
                }
            }
        },
        _ => match ai_config.provider {
            AiProviderKind::Ollama => {
                let base = ai_config
                    .endpoint_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("http://127.0.0.1:11434");
                let model = ai_config
                    .model
                    .as_deref()
                    .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("default"))
                    .unwrap_or("llama3.2");
                call_ollama_generate(base, model, &safe_prompt, &safe_context).await
            }
            AiProviderKind::OpenAiCompatible => {
                if let Some(ref endpoint) = ai_config.endpoint_url
                    && !endpoint.trim().is_empty()
                {
                    let api_key = preloaded_api_key;
                    let model = ai_config
                        .model
                        .as_deref()
                        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("default"))
                        .unwrap_or("gpt-4o-mini");
                    call_openai_compatible(
                        endpoint,
                        model,
                        api_key.as_deref(),
                        ai_config.allow_insecure_http,
                        &safe_prompt,
                        &safe_context,
                    )
                    .await
                } else {
                    Err(AppError::config(
                        "BYOK AI provider requires `ai_config.endpoint_url`",
                    ))
                }
            }
            AiProviderKind::Anthropic => {
                let endpoint = ai_config
                    .endpoint_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://api.anthropic.com");
                let model = ai_config
                    .model
                    .as_deref()
                    .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("default"))
                    .unwrap_or("claude-3-5-sonnet-latest");
                call_anthropic_messages(
                    endpoint,
                    model,
                    preloaded_api_key.as_deref(),
                    ai_config.allow_insecure_http,
                    &safe_prompt,
                    &safe_context,
                )
                .await
            }
            AiProviderKind::AcpCli => {
                call_local_acp_cli(
                    trimmed_agent,
                    ai_config.model.as_deref(),
                    &safe_prompt,
                    &safe_context,
                    scoped_kubeconfig,
                )
                .await
            }
        },
    };

    let response_text = match provider_text {
        Ok(text) => SafetyGuard::redact_text_secrets(&text),
        Err(err) => {
            // Honest offline diagnostic summary if local agent/endpoint is unreachable,
            // while still preserving Ask-First proposal workflow when applicable.
            if proposed_mutation.is_some() {
                let safe_err = SafetyGuard::redact_text_secrets(&err.message);
                format!(
                    "Prepared redacted change proposal for review (provider `{agent_id}` unavailable: {safe_err}). Approve or Deny below before any cluster mutation executes."
                )
            } else {
                return Err(err);
            }
        }
    };

    Ok(AiPromptOutcome {
        response_text,
        tool_notice: Some((
            "context_redactor".to_owned(),
            "Scrubbed Kubernetes Secrets and credentials before sending context".to_owned(),
        )),
        pending_proposal: proposed_mutation,
    })
}

/// Converts an [`AiPromptOutcome`] into the ordered [`AiEvent`] stream and registers any
/// proposed mutation inside `approvals` without executing it.
pub fn outcome_to_events(
    session_id: &AiSessionId,
    outcome: AiPromptOutcome,
    approvals: &AiApprovalStore,
) -> Vec<AiEvent> {
    let mut evs = Vec::new();
    if let Some((tool_name, summary)) = outcome.tool_notice {
        evs.push(AiEvent::ToolCallNotice {
            session_id: session_id.clone(),
            tool_name,
            summary,
        });
    }
    evs.push(AiEvent::TextDelta {
        session_id: session_id.clone(),
        text: outcome.response_text.clone(),
    });
    if let Some(pending) = outcome.pending_proposal {
        let safe_proposal = approvals.insert(pending);
        evs.push(AiEvent::ApprovalRequired(safe_proposal));
    }
    evs.push(AiEvent::Completed {
        session_id: session_id.clone(),
        summary: "AI response completed (read-only analysis; mutations require explicit approval)"
            .to_owned(),
    });
    evs
}

async fn call_ollama_generate(
    base_url: &str,
    model: &str,
    prompt: &str,
    context: &str,
) -> Result<String, AppError> {
    let url = format!("{}/api/generate", base_url.trim_end_matches('/'));
    let payload = json!({
        "model": model,
        "stream": false,
        "prompt": format!(
            "You are Clustivo's read-only Kubernetes assistant. Never assume mutations are auto-approved.\nContext:\n{context}\n\nUser request:\n{prompt}"
        )
    })
    .to_string();
    let resp = http_request(
        "POST",
        &url,
        &[("Content-Type", "application/json")],
        Some(&payload),
        AI_HTTP_TIMEOUT,
    )
    .await?;
    if !(200..300).contains(&resp.status_code) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("Ollama returned HTTP {}", resp.status_code),
        ));
    }
    let val: Value = serde_json::from_str(&resp.body)?;
    Ok(val
        .get("response")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned())
}

/// Refuses transmitting an `Authorization` header over a non-loopback plaintext `http://`
/// endpoint unless `allow_insecure_http` is explicitly opted in (`SEC-12`).
pub fn validate_ai_http_auth_transport(
    url: &str,
    has_auth: bool,
    allow_insecure_http: bool,
) -> Result<(), AppError> {
    if has_auth
        && url.trim().to_ascii_lowercase().starts_with("http://")
        && !is_loopback_http_url(url)
        && !allow_insecure_http
    {
        return Err(AppError::validation(
            "refusing to send AI Authorization token over non-loopback `http://` endpoint (use `https://` or set `ai_config.allow_insecure_http = true`)",
        ));
    }
    Ok(())
}

async fn call_openai_compatible(
    endpoint_url: &str,
    model: &str,
    api_key: Option<&str>,
    allow_insecure_http: bool,
    prompt: &str,
    context: &str,
) -> Result<String, AppError> {
    let trimmed = endpoint_url.trim_end_matches('/');
    let url = if trimmed.ends_with("/chat/completions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/v1/chat/completions")
    };
    let has_auth = api_key.is_some_and(|k| !k.is_empty());
    validate_ai_http_auth_transport(&url, has_auth, allow_insecure_http)?;

    let payload = json!({
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are Clustivo's Ask-First Kubernetes troubleshooting assistant. All secrets have been redacted. Propose minimal safe diffs for human approval."
            },
            {
                "role": "user",
                "content": format!("Context:\n{context}\n\nQuestion:\n{prompt}")
            }
        ]
    })
    .to_string();

    let auth_header;
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(key) = api_key.filter(|k| !k.is_empty()) {
        auth_header = format!("Bearer {key}");
        headers.push(("Authorization", auth_header.as_str()));
    }

    let resp = http_request("POST", &url, &headers, Some(&payload), AI_HTTP_TIMEOUT).await?;
    if !(200..300).contains(&resp.status_code) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("AI endpoint returned HTTP {}", resp.status_code),
        ));
    }
    let val: Value = serde_json::from_str(&resp.body)?;
    Ok(val
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned())
}

async fn call_anthropic_messages(
    endpoint_url: &str,
    model: &str,
    api_key: Option<&str>,
    allow_insecure_http: bool,
    prompt: &str,
    context: &str,
) -> Result<String, AppError> {
    let trimmed = endpoint_url.trim_end_matches('/');
    let url = if trimmed.ends_with("/messages") {
        trimmed.to_owned()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    };
    let has_auth = api_key.is_some_and(|k| !k.is_empty());
    validate_ai_http_auth_transport(&url, has_auth, allow_insecure_http)?;

    let payload = json!({
        "model": model,
        "max_tokens": 2048,
        "system": "You are Clustivo's Ask-First Kubernetes troubleshooting assistant. All secrets have been redacted. Propose minimal safe diffs for human approval.",
        "messages": [
            {
                "role": "user",
                "content": format!("Context:\n{context}\n\nQuestion:\n{prompt}")
            }
        ]
    })
    .to_string();

    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("anthropic-version", ANTHROPIC_API_VERSION),
    ];
    if let Some(key) = api_key.filter(|k| !k.is_empty()) {
        headers.push(("x-api-key", key));
    }

    let resp = http_request("POST", &url, &headers, Some(&payload), AI_HTTP_TIMEOUT).await?;
    if !(200..300).contains(&resp.status_code) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("Anthropic endpoint returned HTTP {}", resp.status_code),
        ));
    }
    let val: Value = serde_json::from_str(&resp.body)?;
    let text = val
        .get("content")
        .and_then(Value::as_array)
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    Ok(text)
}

/// Maps each supported local AI CLI binary to its non-interactive invocation argv (`T3-25`, `BUG-20`).
///
/// Full diagnostic context is always delivered over `stdin` rather than process `argv`.
/// When `model` is `Some(m)` (non-empty and not `"default"`), passes `--model <m>` (or `run <m>`
/// for Ollama) after rejecting option injection / whitespace / control characters.
pub fn build_acp_cli_args(agent_id: &str, model: Option<&str>) -> Result<Vec<String>, AppError> {
    let clean_model = match model
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"))
    {
        Some(mdl) => {
            if mdl.starts_with('-') || mdl.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(AppError::validation(format!(
                    "invalid AI model name `{mdl}`"
                )));
            }
            Some(mdl.to_owned())
        }
        None => None,
    };

    match agent_id {
        "claude" => {
            let mut args = vec!["--print".to_owned()];
            if let Some(mdl) = clean_model {
                args.push("--model".to_owned());
                args.push(mdl);
            }
            Ok(args)
        }
        "codex" => {
            let mut args = vec!["exec".to_owned()];
            if let Some(mdl) = clean_model {
                args.push("--model".to_owned());
                args.push(mdl);
            }
            args.push("-".to_owned());
            Ok(args)
        }
        "gemini" => {
            let mut args = Vec::new();
            if let Some(mdl) = clean_model {
                args.push("--model".to_owned());
                args.push(mdl);
            }
            args.push("-p".to_owned());
            args.push(
                "Analyze the Kubernetes troubleshooting context on stdin without mutating the cluster."
                    .to_owned(),
            );
            Ok(args)
        }
        "ollama" => {
            let mdl = clean_model.unwrap_or_else(|| "llama3.2".to_owned());
            Ok(vec!["run".to_owned(), mdl])
        }
        "opencode" => {
            let mut args = vec!["run".to_owned()];
            if let Some(mdl) = clean_model {
                args.push("--model".to_owned());
                args.push(mdl);
            }
            Ok(args)
        }
        "aider" => {
            let mut args = Vec::new();
            if let Some(mdl) = clean_model {
                args.push("--model".to_owned());
                args.push(mdl);
            }
            args.extend([
                "--no-auto-commits".to_owned(),
                "--yes".to_owned(),
                "--message".to_owned(),
                "Analyze the Kubernetes troubleshooting context on stdin and propose read-only recommendations."
                    .to_owned(),
            ]);
            Ok(args)
        }
        other => Err(AppError::validation(format!(
            "unknown ACP agent `{other}`; refusing to spawn arbitrary binary"
        ))),
    }
}

const MAX_ACP_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACP_STDERR_BYTES: usize = 256 * 1024;

async fn read_acp_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let Some(mut r) = reader else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < limit {
            let take = (limit - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(buf)
}

fn isolated_missing_kubeconfig_path() -> PathBuf {
    std::env::temp_dir()
        .join(format!("clustivo-ai-no-kubeconfig-{}", std::process::id()))
        .join("nonexistent-kubeconfig.yaml")
}

async fn call_local_acp_cli(
    agent_id: &str,
    model: Option<&str>,
    prompt: &str,
    context: &str,
    scoped_kubeconfig: Option<&EphemeralKubeconfigGuard>,
) -> Result<String, AppError> {
    let allowed = KNOWN_ACP_CLI_BINARIES
        .iter()
        .any(|(b, _, _)| *b == agent_id);
    if !allowed {
        return Err(AppError::validation(format!(
            "unknown ACP agent `{agent_id}`; refusing to spawn arbitrary binary"
        )));
    }
    let cli_args = build_acp_cli_args(agent_id, model)?;
    let combined = format!(
        "Read-only Kubernetes diagnosis (do not apply mutations).\nContext:\n{context}\n\nRequest:\n{prompt}"
    );

    let login_path = if cfg!(target_os = "macos") {
        resolve_login_shell_path().await
    } else {
        None
    };
    let search_path = login_path
        .clone()
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_default();
    let extra_dirs = expanded_ai_cli_search_dirs(resolve_os_home_dir().as_deref());
    let resolved_bin = find_executable_in_path_and_dirs(agent_id, &search_path, &extra_dirs)
        .unwrap_or_else(|| PathBuf::from(agent_id));

    // Pass prompt/context via stdin (never process `argv`) and point `KUBECONFIG` to a
    // guaranteed-nonexistent private path when no scoped ephemeral kubeconfig is attached so
    // external CLIs can never silently fall back to `~/.kube/config` (`SEC-16`, `DR-27`, `DR-44`).
    let mut cmd = command_no_window(&resolved_bin);
    cmd.args(&cli_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(guard) = scoped_kubeconfig {
        cmd.env("KUBECONFIG", guard.path());
    } else {
        cmd.env("KUBECONFIG", isolated_missing_kubeconfig_path());
    }
    if let Some(path) = login_path {
        cmd.env("PATH", path);
    }
    let child = cmd.spawn().map_err(|e| {
        AppError::new(
            ErrorKind::Unsupported,
            format!("local ACP agent `{agent_id}` not available: {e}"),
        )
    })?;
    run_acp_child_with_stdin_timeout(agent_id, child, combined.as_bytes(), AI_HTTP_TIMEOUT).await
}

/// Writes `stdin_payload` and drains stdout/stderr concurrently inside `timeout` with bounded
/// output caps (`2 MiB` stdout / `256 KiB` stderr) and redacted stderr errors (`CONC-16`, `DR-27`).
pub async fn run_acp_child_with_stdin_timeout(
    agent_id: &str,
    mut child: tokio::process::Child,
    stdin_payload: &[u8],
    timeout: Duration,
) -> Result<String, AppError> {
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let wait_res = tokio::time::timeout(timeout, async {
        let write_fut = async {
            if let Some(mut stdin) = child_stdin {
                drop(stdin.write_all(stdin_payload).await);
                drop(stdin.shutdown().await);
            }
        };
        let read_out = read_acp_pipe_bounded(child_stdout, MAX_ACP_STDOUT_BYTES);
        let read_err = read_acp_pipe_bounded(child_stderr, MAX_ACP_STDERR_BYTES);
        let ((), out_res, err_res, status_res) =
            tokio::join!(write_fut, read_out, read_err, child.wait());
        Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    let (stdout_bytes, stderr_bytes, status) = match wait_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => {
            return Err(AppError::internal(format!(
                "ACP agent `{agent_id}` wait failed: {e}"
            )));
        }
        Err(_) => {
            drop(child.kill().await);
            drop(child.wait().await);
            return Err(AppError::internal(format!(
                "ACP agent `{agent_id}` timed out"
            )));
        }
    };
    if !status.success() {
        let stderr_raw = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        let stderr = SafetyGuard::redact_text_secrets(&stderr_raw);
        return Err(AppError::internal(format!(
            "ACP agent `{agent_id}` failed: {stderr}"
        )));
    }
    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn detect_requested_mutation_proposal(
    session_id: &AiSessionId,
    prompt: &str,
    cluster_id: Option<&ClusterId>,
    context_key: Option<&ObjectKey>,
    snapshot: Option<&ClusterSnapshot>,
) -> Option<PendingAiProposal> {
    let lower = prompt.to_ascii_lowercase();
    let key = context_key?.clone();
    let cid = cluster_id
        .cloned()
        .unwrap_or_else(|| key.cluster_id.clone());

    let seq = PROPOSAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let proposal_id = format!("ai-prop-{seq}");

    if lower.contains("scale") {
        let target_replicas = extract_first_number(&lower).unwrap_or(3).clamp(0, 100);
        let before_replicas = snapshot
            .and_then(|s| s.resources_by_kind.get(&key.kind.canonical_key()))
            .and_then(|rows| rows.iter().find(|r| r.key.name == key.name))
            .and_then(|r| r.ready_ratio.map(|(_, d)| d))
            .unwrap_or(1);
        return Some(PendingAiProposal {
            proposal: AiActionProposal {
                proposal_id,
                session_id: session_id.clone(),
                cluster_id: cid,
                title: format!("Scale {} to {target_replicas} replicas", key.name),
                description: "Proposed workload scale change gated behind explicit human approval."
                    .to_owned(),
                command_preview: format!(
                    "kubectl scale {}/{} --replicas={target_replicas}",
                    key.kind.kind.to_ascii_lowercase(),
                    key.display_qualified()
                ),
                redacted_diff_before: format!("spec:\n  replicas: {before_replicas}\n"),
                redacted_diff_after: format!("spec:\n  replicas: {target_replicas}\n"),
                risk_tier: "standard".to_owned(),
            },
            command: Some(CoreCommand::ScaleWorkload {
                key,
                replicas: target_replicas,
            }),
        });
    }

    if lower.contains("restart") {
        return Some(PendingAiProposal {
            proposal: AiActionProposal {
                proposal_id,
                session_id: session_id.clone(),
                cluster_id: cid,
                title: format!("Rollout restart {}", key.name),
                description: "Proposed rolling restart gated behind explicit human approval."
                    .to_owned(),
                command_preview: format!(
                    "kubectl rollout restart {}/{}",
                    key.kind.kind.to_ascii_lowercase(),
                    key.display_qualified()
                ),
                redacted_diff_before: "metadata:\n  annotations: {}\n".to_owned(),
                redacted_diff_after:
                    "metadata:\n  annotations:\n    kubectl.kubernetes.io/restartedAt: <now>\n"
                        .to_owned(),
                risk_tier: "standard".to_owned(),
            },
            command: Some(CoreCommand::RolloutRestart { key }),
        });
    }

    if lower.contains("delete") {
        return Some(PendingAiProposal {
            proposal: AiActionProposal {
                proposal_id,
                session_id: session_id.clone(),
                cluster_id: cid,
                title: format!("Delete {} {}", key.kind.kind, key.name),
                description: "High-risk deletion proposed by AI; requires explicit human approval."
                    .to_owned(),
                command_preview: format!(
                    "kubectl delete {} {}",
                    key.kind.kind.to_ascii_lowercase(),
                    key.display_qualified()
                ),
                redacted_diff_before: format!(
                    "kind: {}\nmetadata:\n  name: {}\n",
                    key.kind.kind, key.name
                ),
                redacted_diff_after: "# Resource will be deleted\n".to_owned(),
                risk_tier: "high".to_owned(),
            },
            command: Some(CoreCommand::DeleteResource {
                key: key.clone(),
                force: false,
                confirmation_name: None,
            }),
        });
    }

    None
}

fn extract_first_number(text: &str) -> Option<i32> {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|tok| !tok.is_empty())
        .and_then(|tok| tok.parse::<i32>().ok())
}

fn expanded_ai_cli_search_dirs(home: Option<&std::path::Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(h) = home {
        dirs.push(h.join(".local").join("bin"));
        dirs.push(h.join(".bun").join("bin"));
        dirs.push(h.join(".cargo").join("bin"));
        dirs.push(h.join(".npm-global").join("bin"));

        let nvm_root = h.join(".nvm").join("versions").join("node");
        if let Ok(entries) = std::fs::read_dir(&nvm_root) {
            let mut nvm_bins: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path().join("bin"))
                .filter(|p| p.is_dir())
                .collect();
            nvm_bins.sort();
            nvm_bins.reverse();
            dirs.extend(nvm_bins);
        }

        for fnm_root in [
            h.join(".local")
                .join("share")
                .join("fnm")
                .join("node-versions"),
            h.join(".fnm").join("node-versions"),
        ] {
            if let Ok(entries) = std::fs::read_dir(&fnm_root) {
                let mut fnm_bins: Vec<PathBuf> = entries
                    .filter_map(Result::ok)
                    .map(|e| e.path().join("installation").join("bin"))
                    .filter(|p| p.is_dir())
                    .collect();
                fnm_bins.sort();
                fnm_bins.reverse();
                dirs.extend(fnm_bins);
            }
        }
    }

    #[cfg(not(windows))]
    {
        for prefix in [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/home/linuxbrew/.linuxbrew/bin",
        ] {
            let p = PathBuf::from(prefix);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }

    dirs
}

fn find_executable_in_path_and_dirs(
    binary: &str,
    path_env: &str,
    extra_dirs: &[PathBuf],
) -> Option<PathBuf> {
    find_executable_in_path_and_dirs_for_mode(binary, path_env, extra_dirs, cfg!(windows))
}

fn find_executable_in_path_and_dirs_for_mode(
    binary: &str,
    path_env: &str,
    extra_dirs: &[PathBuf],
    windows_mode: bool,
) -> Option<PathBuf> {
    let dirs = std::env::split_paths(path_env).chain(extra_dirs.iter().cloned());
    for dir in dirs {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        if windows_mode {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{binary}.{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use clustivo_platform::{KeychainBackend, MockKeychainBackend};
    use clustivo_terminal::{EphemeralKubeconfigAuth, EphemeralKubeconfigExec};
    use clustivo_types::{
        AiConfig, AiProviderKind, AiSessionId, ClusterId, CoreCommand, ObjectKey, ResourceKindRef,
        ResourceUid,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{
        attach_confirmation_name, build_acp_cli_args, create_scoped_agent_kubeconfig_with_auth,
        detect_requested_mutation_proposal, expanded_ai_cli_search_dirs,
        find_executable_in_path_and_dirs_for_mode, run_ai_prompt,
    };

    #[test]
    fn find_executable_in_path_probes_exe_cmd_and_bat_on_windows_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path();
        let path_env = bin_dir.to_string_lossy().into_owned();

        std::fs::write(bin_dir.join("claude.cmd"), b"@echo off\r\n").unwrap();
        std::fs::write(bin_dir.join("codex.bat"), b"@echo off\r\n").unwrap();
        std::fs::write(bin_dir.join("gemini.exe"), b"MZ").unwrap();

        // Unix mode does not probe Windows script extensions.
        assert!(
            find_executable_in_path_and_dirs_for_mode("claude", &path_env, &[], false).is_none()
        );
        assert!(
            find_executable_in_path_and_dirs_for_mode("codex", &path_env, &[], false).is_none()
        );
        assert!(
            find_executable_in_path_and_dirs_for_mode("gemini", &path_env, &[], false).is_none()
        );

        // Windows mode discovers `.exe`, `.cmd`, and `.bat` shims.
        assert_eq!(
            find_executable_in_path_and_dirs_for_mode("claude", &path_env, &[], true),
            Some(bin_dir.join("claude.cmd"))
        );
        assert_eq!(
            find_executable_in_path_and_dirs_for_mode("codex", &path_env, &[], true),
            Some(bin_dir.join("codex.bat"))
        );
        assert_eq!(
            find_executable_in_path_and_dirs_for_mode("gemini", &path_env, &[], true),
            Some(bin_dir.join("gemini.exe"))
        );
    }

    #[tokio::test]
    async fn t3_25_anthropic_messages_api_and_per_cli_flags_and_auth_kubeconfig() {
        // 1. Per-CLI flags map cleanly (never hardcoded `--print`).
        assert_eq!(build_acp_cli_args("claude", None).unwrap(), vec!["--print"]);
        assert_eq!(
            build_acp_cli_args("codex", None).unwrap(),
            vec!["exec", "-"]
        );
        assert_eq!(build_acp_cli_args("gemini", None).unwrap()[0], "-p");
        assert_eq!(
            build_acp_cli_args("ollama", Some("qwen2.5")).unwrap(),
            vec!["run", "qwen2.5"]
        );
        assert_eq!(build_acp_cli_args("opencode", None).unwrap(), vec!["run"]);
        assert!(
            build_acp_cli_args("aider", None)
                .unwrap()
                .iter()
                .any(|a| a == "--message")
        );

        // 2. Anthropic Messages API sends `/v1/messages`, `x-api-key`, and `anthropic-version`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"id":"msg_1","type":"message","content":[{"type":"text","text":"Pod OOMKilled due to 128Mi limit."}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let keychain = MockKeychainBackend::new();
        keychain
            .set_secret(
                clustivo_platform::CLUSTIVO_KEYCHAIN_SERVICE,
                "anthropic-test-key",
                "sk-ant-test-secret",
            )
            .unwrap();
        let cfg = AiConfig {
            enabled: true,
            provider: AiProviderKind::Anthropic,
            endpoint_url: Some(format!("http://{addr}")),
            model: Some("claude-3-5-sonnet-latest".to_owned()),
            keychain_api_key_ref: Some("anthropic-test-key".to_owned()),
            ..AiConfig::default()
        };
        let outcome = run_ai_prompt(
            &AiSessionId::new("s-ant"),
            "anthropic",
            "Why did my pod crash?",
            None,
            None,
            None,
            &cfg,
            &keychain,
            None,
        )
        .await
        .unwrap();
        let raw_req = server_task.await.unwrap();
        assert!(
            raw_req.starts_with("POST /v1/messages HTTP/1.1"),
            "{raw_req}"
        );
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains("x-api-key: sk-ant-test-secret")
        );
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains("anthropic-version: 2023-06-01")
        );
        assert!(outcome.response_text.contains("OOMKilled"));

        // 3. Hydrated auth kubeconfig includes exec plugin & token.
        let auth = EphemeralKubeconfigAuth::default()
            .with_token("short-lived-oidc-token")
            .with_exec(
                EphemeralKubeconfigExec::new("client.authentication.k8s.io/v1beta1", "aws")
                    .with_args(["eks", "get-token"]),
            );
        let guard = create_scoped_agent_kubeconfig_with_auth(
            &ClusterId::from("prod-eks"),
            "https://eks.example.internal",
            None,
            Some("payments".to_owned()),
            false,
            &auth,
        )
        .unwrap();
        let rendered = std::fs::read_to_string(guard.path()).unwrap();
        assert!(rendered.contains("short-lived-oidc-token"));
        assert!(
            rendered.contains("command: \"aws\"") || rendered.contains("command: aws"),
            "unexpected kubeconfig yaml:\n{rendered}"
        );

        // 4. Confirmation name propagation onto delete proposal.
        let key = ObjectKey {
            cluster_id: ClusterId::from("prod-eks"),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "checkout-0".to_owned(),
            uid: ResourceUid::from("uid-1"),
        };
        let mut prop = detect_requested_mutation_proposal(
            &AiSessionId::new("s-del"),
            "delete pod checkout-0",
            Some(&ClusterId::from("prod-eks")),
            Some(&key),
            None,
        )
        .unwrap();
        attach_confirmation_name(&mut prop, Some("checkout-0".to_owned()));
        assert!(matches!(
            prop.command,
            Some(CoreCommand::DeleteResource {
                confirmation_name: Some(ref name),
                ..
            }) if name == "checkout-0"
        ));

        // 5. T3-38: expanded search directories include ~/.local/bin, ~/.bun/bin, nvm, fnm.
        let home_tmp = tempfile::tempdir().unwrap();
        let bun_bin = home_tmp.path().join(".bun").join("bin");
        let nvm_bin = home_tmp
            .path()
            .join(".nvm")
            .join("versions")
            .join("node")
            .join("v22.12.0")
            .join("bin");
        std::fs::create_dir_all(&bun_bin).unwrap();
        std::fs::create_dir_all(&nvm_bin).unwrap();
        std::fs::write(bun_bin.join("opencode"), b"#!/bin/sh\n").unwrap();
        std::fs::write(nvm_bin.join("codex"), b"#!/bin/sh\n").unwrap();
        let extra = expanded_ai_cli_search_dirs(Some(home_tmp.path()));
        assert_eq!(
            find_executable_in_path_and_dirs_for_mode("opencode", "", &extra, false),
            Some(bun_bin.join("opencode"))
        );
        assert_eq!(
            find_executable_in_path_and_dirs_for_mode("codex", "", &extra, false),
            Some(nvm_bin.join("codex"))
        );

        // 6. DR-27: Isolated missing KUBECONFIG path does not exist and never points to ~/.kube/config.
        let missing_kc = super::isolated_missing_kubeconfig_path();
        assert!(!missing_kc.exists());
        assert!(
            missing_kc
                .to_string_lossy()
                .contains("clustivo-ai-no-kubeconfig")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dr27_acp_child_caps_output_and_redacts_stderr_secrets() {
        use std::process::Stdio;
        use std::time::Duration;

        let mut cmd = clustivo_platform::process::command_no_window("sh");
        cmd.args([
            "-c",
            "printf 'fatal error: Bearer sk-ant-secret-token-999999 password=hunter2\\n' >&2; exit 1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let child = cmd.spawn().unwrap();
        let err =
            super::run_acp_child_with_stdin_timeout("claude", child, b"hi", Duration::from_secs(5))
                .await
                .unwrap_err();
        assert!(!err.message.contains("sk-ant-secret-token-999999"));
        assert!(!err.message.contains("hunter2"));
        assert!(err.message.contains("[REDACTED]"));
    }
}
