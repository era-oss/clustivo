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
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend};
use clustivo_terminal::{EphemeralKubeconfigGuard, EphemeralKubeconfigSpec};
use clustivo_types::{
    AiActionProposal, AiAgentInfo, AiConfig, AiEvent, AiProviderKind, AiSessionId, AppError,
    ClusterId, ClusterSnapshot, CoreCommand, ErrorKind, ObjectKey,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use crate::http_local::{http_request, is_loopback_http_url};
use crate::safety::SafetyGuard;

const AI_HTTP_TIMEOUT: Duration = Duration::from_secs(45);
static PROPOSAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Known local CLI coding / troubleshooting agents probed read-only on `PATH`.
const KNOWN_ACP_CLI_BINARIES: &[(&str, &str, AiProviderKind)] = &[
    ("claude", "Claude Code (ACP CLI)", AiProviderKind::AcpCli),
    ("codex", "Codex CLI (ACP CLI)", AiProviderKind::AcpCli),
    ("gemini", "Gemini CLI (ACP CLI)", AiProviderKind::AcpCli),
    ("aider", "Aider (ACP CLI)", AiProviderKind::AcpCli),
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

/// Thread-safe registry of pending AI mutation proposals enforcing the "Ask First" diff gate.
#[derive(Debug, Default)]
pub struct AiApprovalStore {
    pending: RwLock<BTreeMap<String, PendingAiProposal>>,
}

impl AiApprovalStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parks a secret-redacted proposal awaiting human approval.
    pub fn insert(&self, mut entry: PendingAiProposal) -> AiActionProposal {
        entry.proposal.redacted_diff_before =
            SafetyGuard::redact_text_secrets(&entry.proposal.redacted_diff_before);
        entry.proposal.redacted_diff_after =
            SafetyGuard::redact_text_secrets(&entry.proposal.redacted_diff_after);
        entry.proposal.command_preview =
            SafetyGuard::redact_text_secrets(&entry.proposal.command_preview);
        let proposal = entry.proposal.clone();
        if let Ok(mut guard) = self.pending.write() {
            guard.insert(proposal.proposal_id.clone(), entry);
        }
        proposal
    }

    /// Removes and returns a pending proposal for execution after explicit human approval.
    pub fn take(&self, proposal_id: &str) -> Option<PendingAiProposal> {
        self.pending
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(proposal_id))
    }

    /// Returns a snapshot of currently pending proposals (useful for tests/diagnostics).
    #[must_use]
    pub fn list_pending(&self) -> Vec<AiActionProposal> {
        self.pending
            .read()
            .ok()
            .map(|g| g.values().map(|p| p.proposal.clone()).collect())
            .unwrap_or_default()
    }
}

/// Auto-discovers installed local ACP CLI agents and configured BYOK/Ollama providers without
/// executing external network calls.
pub async fn discover_ai_agents(config: &AiConfig) -> Vec<AiAgentInfo> {
    let search_path = if cfg!(target_os = "macos") {
        resolve_login_shell_path()
            .await
            .or_else(|| std::env::var("PATH").ok())
            .unwrap_or_default()
    } else {
        std::env::var("PATH").unwrap_or_default()
    };

    let mut agents = Vec::new();
    for (bin, display_name, provider) in KNOWN_ACP_CLI_BINARIES {
        let found = find_executable_in_path(bin, &search_path);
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
    let spec = EphemeralKubeconfigSpec {
        context_name: format!("clustivo-ai-ro-{}", cluster_id.0),
        cluster_name: Some(cluster_id.0.clone()),
        server: server_url.to_owned(),
        namespace,
        ca_data_b64,
        insecure_skip_tls_verify: false,
        client_cert_data_b64: None,
        client_key_data_b64: None,
        token: None,
    };
    EphemeralKubeconfigGuard::for_context(&spec)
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

    // Try configured HTTP backend (Ollama or BYOK OpenAI-compatible) if endpoint_url is set.
    let provider_text = match ai_config.provider {
        AiProviderKind::Ollama => {
            let base = ai_config
                .endpoint_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("http://127.0.0.1:11434");
            let model = ai_config.model.as_deref().unwrap_or("llama3.2");
            call_ollama_generate(base, model, &safe_prompt, &safe_context).await
        }
        AiProviderKind::OpenAiCompatible | AiProviderKind::Anthropic => {
            if let Some(ref endpoint) = ai_config.endpoint_url
                && !endpoint.trim().is_empty()
            {
                let api_key = ai_config
                    .keychain_api_key_ref
                    .as_deref()
                    .and_then(|kref| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, kref).ok())
                    .flatten();
                let model = ai_config.model.as_deref().unwrap_or("gpt-4o-mini");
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
        AiProviderKind::AcpCli => {
            call_local_acp_cli(agent_id, &safe_prompt, &safe_context, scoped_kubeconfig).await
        }
    };

    let response_text = match provider_text {
        Ok(text) => SafetyGuard::redact_text_secrets(&text),
        Err(err) => {
            // Honest offline diagnostic summary if local agent/endpoint is unreachable,
            // while still preserving Ask-First proposal workflow when applicable.
            if proposed_mutation.is_some() {
                format!(
                    "Prepared redacted change proposal for review (provider `{agent_id}` unavailable: {}). Approve or Deny below before any cluster mutation executes.",
                    err.message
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

async fn call_local_acp_cli(
    agent_id: &str,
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
    let combined = format!(
        "Read-only Kubernetes diagnosis (do not apply mutations).\nContext:\n{context}\n\nRequest:\n{prompt}"
    );
    // Pass prompt/context via stdin (never process `argv`) and strip `KUBECONFIG` when no
    // scoped ephemeral kubeconfig is attached (`SEC-16`).
    let mut cmd = command_no_window(agent_id);
    cmd.arg("--print")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(guard) = scoped_kubeconfig {
        cmd.env("KUBECONFIG", guard.path());
    } else {
        cmd.env_remove("KUBECONFIG");
    }
    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }
    let mut child = cmd.spawn().map_err(|e| {
        AppError::new(
            ErrorKind::Unsupported,
            format!("local ACP agent `{agent_id}` not available: {e}"),
        )
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        drop(stdin.write_all(combined.as_bytes()).await);
        drop(stdin.shutdown().await);
    }
    let output = tokio::time::timeout(AI_HTTP_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| AppError::internal(format!("ACP agent `{agent_id}` timed out")))?
        .map_err(|e| AppError::internal(format!("ACP agent `{agent_id}` wait failed: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::internal(format!(
            "ACP agent `{agent_id}` failed: {stderr}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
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

fn find_executable_in_path(binary: &str, path_env: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{binary}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}
