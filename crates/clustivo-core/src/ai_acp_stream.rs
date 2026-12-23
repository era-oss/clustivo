//! Streaming AI Agent protocol adapters & structured Ask-First YAML diff proposal parser:
//! - **Native ACP stdio JSON-RPC 2.0 client** (`opencode acp`, `claude-agent-acp`, `codex-acp`, `pi-acp`)
//! - **Pi / Oh-My-Pi (`omp`) JSONL RPC streaming client** (`--mode rpc`)
//! - **Claude `--output-format stream-json` NDJSON parser**
//! - **Structured `Ask-First` YAML Diff Proposal Parser** (`parse_structured_ai_proposals`),
//!   replacing naive keyword matching and strictly routing mutations through [`SafetyGuard`].
//!
//! All spawned child processes strictly use `clustivo_platform::process::command_no_window`
//! so Windows never flashes console windows (`AGENTS.md`).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clustivo_platform::process::command_no_window;
use clustivo_terminal::EphemeralKubeconfigGuard;
use clustivo_types::{
    AiActionProposal, AiEvent, AiSessionId, AppError, ClusterId, CoreCommand, ErrorKind, ObjectKey,
    ResourceKindRef, ResourceUid,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::ai_acp::PendingAiProposal;
use crate::safety::SafetyGuard;

const MAX_STREAM_LINE_BYTES: usize = 512 * 1024;
const MAX_STREAM_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_STREAM_TIMEOUT: Duration = Duration::from_secs(60);
static STRUCTURED_PROPOSAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Launch specification for streaming ACP stdio or Pi/OMP JSONL RPC sessions.
#[derive(Clone, Debug)]
pub struct AiStreamLaunchSpec {
    pub agent_id: String,
    pub binary_path: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub kubeconfig_path: Option<PathBuf>,
    pub mcp_server_url: Option<String>,
    pub mcp_auth_token: Option<String>,
    pub extra_path: Option<String>,
    pub timeout: Duration,
}

impl AiStreamLaunchSpec {
    /// Builds a launch spec for native ACP stdio (`opencode acp` or `*-acp` adapter).
    #[must_use]
    pub fn acp_stdio(agent_id: impl Into<String>, binary_path: PathBuf, args: Vec<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            binary_path,
            args,
            cwd: None,
            kubeconfig_path: None,
            mcp_server_url: None,
            mcp_auth_token: None,
            extra_path: None,
            timeout: DEFAULT_STREAM_TIMEOUT,
        }
    }

    /// Builds a launch spec for Pi / Oh-My-Pi JSONL RPC (`pi --mode rpc --tools read` or
    /// `omp --mode rpc --approval-mode always-ask`).
    #[must_use]
    pub fn pi_rpc_jsonl(agent_id: &str, binary_path: PathBuf, model: Option<&str>) -> Self {
        let mut args = vec!["--mode".to_owned(), "rpc".to_owned()];
        if agent_id == "omp" {
            args.push("--approval-mode".to_owned());
            args.push("always-ask".to_owned());
        } else {
            args.push("--tools".to_owned());
            args.push("read".to_owned());
        }
        if let Some(m) = model
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default") && !s.starts_with('-'))
        {
            args.push("--model".to_owned());
            args.push(m.to_owned());
        }
        Self {
            agent_id: agent_id.to_owned(),
            binary_path,
            args,
            cwd: None,
            kubeconfig_path: None,
            mcp_server_url: None,
            mcp_auth_token: None,
            extra_path: None,
            timeout: DEFAULT_STREAM_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_kubeconfig(mut self, guard: Option<&EphemeralKubeconfigGuard>) -> Self {
        self.kubeconfig_path = guard.map(|g| g.path().to_path_buf());
        self
    }
}

/// Output produced by a streaming ACP / JSONL RPC session.
#[derive(Clone, Debug, Default)]
pub struct AiStreamOutcome {
    pub full_text: String,
    pub remote_session_id: Option<String>,
    pub tool_notices: Vec<(String, String)>,
}

/// Executes a single turn over a native **ACP JSON-RPC 2.0 stdio** agent process
/// (`opencode acp`, `claude-agent-acp`, `codex-acp`, `pi-acp`).
pub async fn run_acp_stdio_process(
    session_id: &AiSessionId,
    spec: &AiStreamLaunchSpec,
    prompt_text: &str,
    event_tx: Option<mpsc::Sender<AiEvent>>,
) -> Result<AiStreamOutcome, AppError> {
    let mut child = spawn_isolated_agent_process(spec)?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::internal("ACP child missing stdin pipe"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::internal("ACP child missing stdout pipe"))?;
    let mut reader = BufReader::new(stdout);

    let cwd_str = spec
        .cwd
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| std::env::temp_dir().display().to_string());

    let res = tokio::time::timeout(
        spec.timeout,
        drive_acp_stdio_exchange(
            session_id,
            &mut reader,
            stdin,
            &cwd_str,
            prompt_text,
            spec.mcp_server_url.as_deref(),
            spec.mcp_auth_token.as_deref(),
            event_tx,
        ),
    )
    .await;

    drop(child.kill().await);
    drop(child.wait().await);

    match res {
        Ok(inner) => inner,
        Err(_) => Err(AppError::internal(format!(
            "ACP stdio agent `{}` timed out",
            spec.agent_id
        ))),
    }
}

/// Drives the ACP JSON-RPC 2.0 handshake (`initialize` -> `session/new` -> `session/prompt`)
/// over any async reader/writer pair (unit-testable with `tokio::io::duplex` and real pipes).
#[allow(clippy::too_many_arguments)]
pub async fn drive_acp_stdio_exchange<R, W>(
    session_id: &AiSessionId,
    reader: &mut R,
    mut writer: W,
    cwd: &str,
    prompt_text: &str,
    mcp_server_url: Option<&str>,
    mcp_auth_token: Option<&str>,
    event_tx: Option<mpsc::Sender<AiEvent>>,
) -> Result<AiStreamOutcome, AppError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut outcome = AiStreamOutcome::default();

    // 1. initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": 1,
            "clientInfo": {
                "name": "clustivo",
                "version": env!("CARGO_PKG_VERSION")
            },
            "clientCapabilities": {}
        }
    });
    write_json_line(&mut writer, &init_req).await?;
    let _init_resp =
        wait_for_jsonrpc_response(reader, 1, session_id, &mut outcome, &event_tx).await?;

    // 2. session/new (attaching read-only LocalMcpServer if active)
    let mut mcp_servers = Vec::new();
    if let Some(url) = mcp_server_url.filter(|s| !s.trim().is_empty()) {
        let mut headers = Vec::new();
        if let Some(tok) = mcp_auth_token.filter(|s| !s.trim().is_empty()) {
            headers.push(json!({
                "name": "Authorization",
                "value": format!("Bearer {tok}")
            }));
        }
        mcp_servers.push(json!({
            "name": "clustivo-readonly",
            "type": "http",
            "url": url,
            "headers": headers
        }));
    }
    let new_sess_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "session/new",
        "params": {
            "cwd": cwd,
            "mcpServers": mcp_servers
        }
    });
    write_json_line(&mut writer, &new_sess_req).await?;
    let sess_resp =
        wait_for_jsonrpc_response(reader, 2, session_id, &mut outcome, &event_tx).await?;
    let remote_sid = sess_resp
        .pointer("/result/sessionId")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_owned();
    outcome.remote_session_id = Some(remote_sid.clone());

    // 3. session/prompt
    let prompt_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "session/prompt",
        "params": {
            "sessionId": remote_sid,
            "prompt": [
                { "type": "text", "text": prompt_text }
            ]
        }
    });
    write_json_line(&mut writer, &prompt_req).await?;
    let prompt_resp =
        wait_for_jsonrpc_response(reader, 3, session_id, &mut outcome, &event_tx).await?;
    if outcome.full_text.is_empty()
        && let Some(final_text) = prompt_resp
            .pointer("/result/text")
            .or_else(|| prompt_resp.pointer("/result/output"))
            .and_then(Value::as_str)
    {
        let safe = SafetyGuard::redact_text_secrets(final_text);
        outcome.full_text.push_str(&safe);
    }

    drop(writer.shutdown().await);
    Ok(outcome)
}

async fn wait_for_jsonrpc_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    expected_id: u64,
    session_id: &AiSessionId,
    outcome: &mut AiStreamOutcome,
    event_tx: &Option<mpsc::Sender<AiEvent>>,
) -> Result<Value, AppError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| AppError::internal(format!("ACP stdio read failed: {e}")))?;
        if n == 0 {
            return Err(AppError::internal(
                "ACP stdio agent closed stdout unexpectedly",
            ));
        }
        if line.len() > MAX_STREAM_LINE_BYTES {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        // Handle streaming `session/update` notifications
        if val.get("method").and_then(Value::as_str) == Some("session/update") {
            handle_acp_session_update(&val, session_id, outcome, event_tx).await;
            continue;
        }

        if val.get("id").and_then(Value::as_u64) == Some(expected_id) {
            if let Some(err) = val.get("error") {
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("ACP error");
                return Err(AppError::internal(SafetyGuard::redact_text_secrets(msg)));
            }
            return Ok(val);
        }
    }
}

async fn handle_acp_session_update(
    msg: &Value,
    session_id: &AiSessionId,
    outcome: &mut AiStreamOutcome,
    event_tx: &Option<mpsc::Sender<AiEvent>>,
) {
    let update = msg
        .pointer("/params/update")
        .or_else(|| msg.get("params"))
        .unwrap_or(msg);
    let kind = update
        .get("sessionUpdate")
        .or_else(|| update.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");

    match kind {
        "agent_message_chunk" | "text_delta" => {
            let chunk = update
                .pointer("/content/text")
                .or_else(|| update.get("text"))
                .or_else(|| update.get("delta"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !chunk.is_empty() && outcome.full_text.len() < MAX_STREAM_TOTAL_BYTES {
                let safe = SafetyGuard::redact_text_secrets(chunk);
                outcome.full_text.push_str(&safe);
                if let Some(tx) = event_tx {
                    drop(
                        tx.send(AiEvent::TextDelta {
                            session_id: session_id.clone(),
                            text: safe,
                        })
                        .await,
                    );
                }
            }
        }
        "tool_call" | "tool_call_update" => {
            let tool_name = update
                .get("title")
                .or_else(|| update.get("toolName"))
                .or_else(|| update.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("running");
            let summary = SafetyGuard::redact_text_secrets(&format!("{tool_name} ({status})"));
            outcome
                .tool_notices
                .push((tool_name.clone(), summary.clone()));
            if let Some(tx) = event_tx {
                drop(
                    tx.send(AiEvent::ToolCallNotice {
                        session_id: session_id.clone(),
                        tool_name,
                        summary,
                    })
                    .await,
                );
            }
        }
        _ => {}
    }
}

/// Executes a single turn over a **Pi / Oh-My-Pi (`omp`) JSONL RPC** child process (`--mode rpc`).
pub async fn run_pi_rpc_jsonl_process(
    session_id: &AiSessionId,
    spec: &AiStreamLaunchSpec,
    prompt_text: &str,
    event_tx: Option<mpsc::Sender<AiEvent>>,
) -> Result<AiStreamOutcome, AppError> {
    let mut child = spawn_isolated_agent_process(spec)?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::internal("Pi/OMP RPC child missing stdin pipe"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::internal("Pi/OMP RPC child missing stdout pipe"))?;
    let mut reader = BufReader::new(stdout);

    let res = tokio::time::timeout(
        spec.timeout,
        drive_pi_rpc_jsonl_exchange(session_id, &mut reader, stdin, prompt_text, event_tx),
    )
    .await;

    drop(child.kill().await);
    drop(child.wait().await);

    match res {
        Ok(inner) => inner,
        Err(_) => Err(AppError::internal(format!(
            "Pi/OMP RPC agent `{}` timed out",
            spec.agent_id
        ))),
    }
}

/// Drives the Pi / Oh-My-Pi JSONL RPC protocol (`{"type":"prompt","message":"..."}`) over
/// any async reader/writer pair.
pub async fn drive_pi_rpc_jsonl_exchange<R, W>(
    session_id: &AiSessionId,
    reader: &mut R,
    mut writer: W,
    prompt_text: &str,
    event_tx: Option<mpsc::Sender<AiEvent>>,
) -> Result<AiStreamOutcome, AppError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut outcome = AiStreamOutcome::default();
    let req = json!({
        "id": "clustivo-1",
        "type": "prompt",
        "message": prompt_text
    });
    write_json_line(&mut writer, &req).await?;
    drop(writer.shutdown().await);

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| AppError::internal(format!("Pi/OMP RPC read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_STREAM_LINE_BYTES {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        let ev_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        match ev_type {
            "message_update" => {
                let delta = val
                    .pointer("/assistantMessageEvent/delta")
                    .or_else(|| val.get("delta"))
                    .or_else(|| val.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !delta.is_empty() && outcome.full_text.len() < MAX_STREAM_TOTAL_BYTES {
                    let safe = SafetyGuard::redact_text_secrets(delta);
                    outcome.full_text.push_str(&safe);
                    if let Some(ref tx) = event_tx {
                        drop(
                            tx.send(AiEvent::TextDelta {
                                session_id: session_id.clone(),
                                text: safe,
                            })
                            .await,
                        );
                    }
                }
            }
            "text_delta" => {
                if let Some(delta) = val
                    .get("delta")
                    .or_else(|| val.get("text"))
                    .and_then(Value::as_str)
                    && !delta.is_empty()
                    && outcome.full_text.len() < MAX_STREAM_TOTAL_BYTES
                {
                    let safe = SafetyGuard::redact_text_secrets(delta);
                    outcome.full_text.push_str(&safe);
                    if let Some(ref tx) = event_tx {
                        drop(
                            tx.send(AiEvent::TextDelta {
                                session_id: session_id.clone(),
                                text: safe,
                            })
                            .await,
                        );
                    }
                }
            }
            "tool_execution_start" | "tool_execution_end" => {
                let tool_name = val
                    .get("toolName")
                    .or_else(|| val.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let summary = SafetyGuard::redact_text_secrets(&format!("{tool_name} ({ev_type})"));
                outcome
                    .tool_notices
                    .push((tool_name.clone(), summary.clone()));
                if let Some(ref tx) = event_tx {
                    drop(
                        tx.send(AiEvent::ToolCallNotice {
                            session_id: session_id.clone(),
                            tool_name,
                            summary,
                        })
                        .await,
                    );
                }
            }
            "response" => {
                if val.get("success").and_then(Value::as_bool) == Some(false) {
                    let err_msg = val
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("Pi/OMP RPC returned failure");
                    return Err(AppError::internal(SafetyGuard::redact_text_secrets(
                        err_msg,
                    )));
                }
                if let Some(sid) = val
                    .pointer("/data/sessionId")
                    .or_else(|| val.get("sessionId"))
                    .and_then(Value::as_str)
                {
                    outcome.remote_session_id = Some(sid.to_owned());
                }
            }
            "agent_end" | "turn_end" => {
                if let Some(sid) = val.get("sessionId").and_then(Value::as_str) {
                    outcome.remote_session_id = Some(sid.to_owned());
                }
                if ev_type == "agent_end" {
                    break;
                }
            }
            "error" => {
                let msg = val
                    .get("message")
                    .or_else(|| val.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("Pi/OMP RPC error");
                return Err(AppError::internal(SafetyGuard::redact_text_secrets(msg)));
            }
            _ => {}
        }
    }

    Ok(outcome)
}

/// Parses a single NDJSON line emitted by `claude --print --output-format stream-json` or
/// `pi --print --mode json`.
#[must_use]
pub fn parse_claude_stream_json_line(line: &str) -> Option<ClaudeStreamEvent> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    let ty = val.get("type").and_then(Value::as_str)?;
    match ty {
        "assistant" => {
            let text = val
                .pointer("/message/content")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                        .filter_map(|b| b.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("")
                })
                .unwrap_or_default();
            if text.is_empty() {
                None
            } else {
                Some(ClaudeStreamEvent::TextDelta(
                    SafetyGuard::redact_text_secrets(&text),
                ))
            }
        }
        "content_block_delta" => val
            .pointer("/delta/text")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| ClaudeStreamEvent::TextDelta(SafetyGuard::redact_text_secrets(s))),
        "result" => {
            let sid = val
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let result_text = val
                .get("result")
                .and_then(Value::as_str)
                .map(SafetyGuard::redact_text_secrets);
            Some(ClaudeStreamEvent::Result {
                session_id: sid,
                text: result_text,
            })
        }
        _ => None,
    }
}

/// Parsed event from Claude CLI `--output-format stream-json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaudeStreamEvent {
    TextDelta(String),
    Result {
        session_id: Option<String>,
        text: Option<String>,
    },
}

/// Extracts structured `Ask-First` mutation proposals from an AI agent's response text.
///
/// Unlike naive keyword matching (which false-positives on questions like `"Should I delete
/// this pod?"`), this parser ONLY emits [`PendingAiProposal`] entries when the AI response
/// contains an explicit fenced ```` ```clustivo-proposal ```` block (YAML or JSON).
/// Every produced proposal has its diff previews and command previews scrubbed via
/// [`SafetyGuard`] and its underlying [`CoreCommand`] routed strictly through `SafetyGuard`
/// on `ApproveAiAction`.
#[must_use]
pub fn parse_structured_ai_proposals(
    session_id: &AiSessionId,
    ai_response: &str,
    default_cluster_id: Option<&ClusterId>,
    default_context_key: Option<&ObjectKey>,
    before_yaml_context: Option<&str>,
) -> Vec<PendingAiProposal> {
    let mut proposals = Vec::new();
    let mut lines = ai_response.lines();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.starts_with("```clustivo-proposal")
            || trimmed.starts_with("~~~clustivo-proposal")
        {
            let fence = if trimmed.starts_with("~~~") {
                "~~~"
            } else {
                "```"
            };
            let mut block_lines = Vec::new();
            for inner in lines.by_ref() {
                if inner.trim().starts_with(fence) {
                    break;
                }
                block_lines.push(inner);
            }
            let block = block_lines.join("\n");
            if let Some(prop) = parse_single_proposal_block(
                session_id,
                &block,
                default_cluster_id,
                default_context_key,
                before_yaml_context,
            ) {
                proposals.push(prop);
            }
        }
    }

    proposals
}

fn parse_single_proposal_block(
    session_id: &AiSessionId,
    block: &str,
    default_cluster_id: Option<&ClusterId>,
    default_context_key: Option<&ObjectKey>,
    before_yaml_context: Option<&str>,
) -> Option<PendingAiProposal> {
    let trimmed = block.trim();
    if trimmed.is_empty() {
        return None;
    }

    let parsed_json: Value = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).ok()?
    } else {
        parse_simple_proposal_yaml(trimmed)?
    };

    let action = parsed_json
        .get("action")
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_lowercase();

    let cid = parsed_json
        .get("cluster_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ClusterId::from)
        .or_else(|| default_cluster_id.cloned())
        .or_else(|| default_context_key.map(|k| k.cluster_id.clone()))?;

    let kind_name = parsed_json
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| default_context_key.map(|k| k.kind.kind.clone()))
        .unwrap_or_else(|| "Deployment".to_owned());

    let namespace = parsed_json
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| default_context_key.and_then(|k| k.namespace.clone()));

    let name = parsed_json
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| default_context_key.map(|k| k.name.clone()))
        .unwrap_or_else(|| "resource".to_owned());

    let target_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: resolve_kind_ref(&kind_name),
        namespace: namespace.clone(),
        name: name.clone(),
        uid: default_context_key
            .filter(|k| k.name == name && k.namespace == namespace)
            .map(|k| k.uid.clone())
            .unwrap_or_else(|| ResourceUid::from(format!("{kind_name}/{name}"))),
    };

    let seq = STRUCTURED_PROPOSAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let proposal_id = format!("ai-sprop-{seq}");

    let title = parsed_json
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{action} {kind_name}/{name}"));
    let description = parsed_json
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            "Structured AI remediation proposal gated behind Ask-First SafetyGuard approval."
                .to_owned()
        });
    let risk_tier = parsed_json
        .get("risk_tier")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if action == "delete" {
                "high".to_owned()
            } else {
                "standard".to_owned()
            }
        });

    let before_yaml = parsed_json
        .get("before_yaml")
        .and_then(Value::as_str)
        .or(before_yaml_context)
        .unwrap_or("")
        .to_owned();

    let (command, command_preview, diff_before, diff_after) = match action.as_str() {
        "apply_yaml" | "patch_yaml" | "apply" => {
            let yaml = parsed_json
                .get("yaml")
                .or_else(|| parsed_json.get("after_yaml"))
                .and_then(Value::as_str)?
                .trim()
                .to_owned();
            if yaml.is_empty() {
                return None;
            }
            let preview = parsed_json
                .get("command_preview")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!(
                        "kubectl apply -f - # {}/{}",
                        kind_name.to_ascii_lowercase(),
                        target_key.display_qualified()
                    )
                });
            let before = if before_yaml.is_empty() {
                format!("kind: {kind_name}\nmetadata:\n  name: {name}\n")
            } else {
                before_yaml
            };
            (
                Some(CoreCommand::ApplyYaml {
                    cluster_id: cid.clone(),
                    yaml: yaml.clone(),
                    force_conflicts: false,
                    confirmation_name: None,
                }),
                preview,
                before,
                yaml,
            )
        }
        "scale" => {
            let replicas = parsed_json
                .get("replicas")
                .and_then(Value::as_i64)
                .and_then(|r| i32::try_from(r).ok())?
                .clamp(0, 500);
            let preview = format!(
                "kubectl scale {}/{} --replicas={replicas}",
                kind_name.to_ascii_lowercase(),
                target_key.display_qualified()
            );
            let before = if before_yaml.is_empty() {
                format!(
                    "kind: {kind_name}\nmetadata:\n  name: {name}\nspec:\n  replicas: <current>\n"
                )
            } else {
                before_yaml
            };
            let after = format!(
                "kind: {kind_name}\nmetadata:\n  name: {name}\nspec:\n  replicas: {replicas}\n"
            );
            (
                Some(CoreCommand::ScaleWorkload {
                    key: target_key,
                    replicas,
                }),
                preview,
                before,
                after,
            )
        }
        "rollout_restart" | "restart" => {
            let preview = format!(
                "kubectl rollout restart {}/{}",
                kind_name.to_ascii_lowercase(),
                target_key.display_qualified()
            );
            (
                Some(CoreCommand::RolloutRestart { key: target_key }),
                preview,
                "metadata:\n  annotations: {}\n".to_owned(),
                "metadata:\n  annotations:\n    kubectl.kubernetes.io/restartedAt: <now>\n"
                    .to_owned(),
            )
        }
        "delete" => {
            let preview = format!(
                "kubectl delete {} {}",
                kind_name.to_ascii_lowercase(),
                target_key.display_qualified()
            );
            (
                Some(CoreCommand::DeleteResource {
                    key: target_key,
                    force: false,
                    confirmation_name: None,
                }),
                preview,
                format!("kind: {kind_name}\nmetadata:\n  name: {name}\n"),
                "# Resource will be deleted\n".to_owned(),
            )
        }
        _ => return None,
    };

    Some(PendingAiProposal {
        proposal: AiActionProposal {
            proposal_id,
            session_id: session_id.clone(),
            cluster_id: cid,
            title: SafetyGuard::redact_text_secrets(&title),
            description: SafetyGuard::redact_text_secrets(&description),
            command_preview: SafetyGuard::redact_text_secrets(&command_preview),
            redacted_diff_before: SafetyGuard::redact_yaml_secrets(&diff_before),
            redacted_diff_after: SafetyGuard::redact_yaml_secrets(&diff_after),
            risk_tier,
        },
        command,
    })
}

fn parse_simple_proposal_yaml(raw: &str) -> Option<Value> {
    let mut map = serde_json::Map::new();
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            i += 1;
            continue;
        };
        let key = k.trim().to_owned();
        let val = v.trim();
        if val == "|" || val == "|-" || val == ">" {
            i += 1;
            let mut block_lines = Vec::new();
            let mut base_indent: Option<usize> = None;
            while i < lines.len() {
                let l = lines[i];
                if l.trim().is_empty() {
                    block_lines.push("");
                    i += 1;
                    continue;
                }
                let indent = l.len() - l.trim_start().len();
                if indent == 0 {
                    break;
                }
                let bi = *base_indent.get_or_insert(indent);
                let strip = indent.min(bi);
                block_lines.push(&l[strip..]);
                i += 1;
            }
            map.insert(key, Value::String(block_lines.join("\n")));
        } else {
            let unquoted = val.trim_matches(['"', '\'']);
            if let Ok(n) = unquoted.parse::<i64>() {
                map.insert(key, Value::Number(n.into()));
            } else {
                map.insert(key, Value::String(unquoted.to_owned()));
            }
            i += 1;
        }
    }
    (!map.is_empty()).then_some(Value::Object(map))
}

fn resolve_kind_ref(kind: &str) -> ResourceKindRef {
    match kind.to_ascii_lowercase().as_str() {
        "pod" | "pods" => ResourceKindRef::pod(),
        "deployment" | "deployments" => ResourceKindRef::deployment(),
        "statefulset" | "statefulsets" => ResourceKindRef::stateful_set(),
        "daemonset" | "daemonsets" => ResourceKindRef::daemon_set(),
        "replicaset" | "replicasets" => ResourceKindRef::replica_set(),
        "service" | "services" => ResourceKindRef::service(),
        "configmap" | "configmaps" => ResourceKindRef::config_map(),
        "secret" | "secrets" => ResourceKindRef::secret(),
        "node" | "nodes" => ResourceKindRef::node(),
        _ => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: kind.to_owned(),
            plural: format!("{}s", kind.to_ascii_lowercase()),
            namespaced: true,
            short_names: Vec::new(),
            category: clustivo_types::ResourceCategory::Custom,
        },
    }
}

fn spawn_isolated_agent_process(
    spec: &AiStreamLaunchSpec,
) -> Result<tokio::process::Child, AppError> {
    let mut cmd = command_no_window(&spec.binary_path);
    cmd.args(&spec.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    if let Some(ref kc) = spec.kubeconfig_path {
        cmd.env("KUBECONFIG", kc);
    } else {
        cmd.env("KUBECONFIG", isolated_missing_kubeconfig());
    }
    if let Some(ref path) = spec.extra_path {
        cmd.env("PATH", path);
    }
    cmd.spawn().map_err(|e| {
        AppError::new(
            ErrorKind::Unsupported,
            format!(
                "failed spawning streaming AI agent `{}`: {e}",
                spec.agent_id
            ),
        )
    })
}

fn isolated_missing_kubeconfig() -> PathBuf {
    std::env::temp_dir()
        .join(format!("clustivo-ai-stream-no-kc-{}", std::process::id()))
        .join("nonexistent-kubeconfig.yaml")
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    val: &Value,
) -> Result<(), AppError> {
    let mut line = val.to_string();
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| AppError::internal(format!("AI stdio write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::internal(format!("AI stdio flush failed: {e}")))?;
    Ok(())
}

/// Checks whether a given local agent binary path supports native ACP stdio (`opencode` or `*-acp`).
#[must_use]
pub fn supports_native_acp_stdio(agent_id: &str, binary_path: &Path) -> bool {
    agent_id == "opencode"
        || agent_id.ends_with("-acp")
        || binary_path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with("-acp"))
}

#[cfg(test)]
mod tests {
    use clustivo_types::{
        AiEvent, AiSessionId, ClusterId, CoreCommand, ObjectKey, ResourceKindRef, ResourceUid,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::mpsc;

    use super::{
        ClaudeStreamEvent, drive_acp_stdio_exchange, drive_pi_rpc_jsonl_exchange,
        parse_claude_stream_json_line, parse_structured_ai_proposals,
    };

    #[tokio::test]
    async fn acp_stdio_exchange_streams_session_updates_and_attaches_mcp() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (client_r, client_w) = tokio::io::split(client_io);
        let (server_r, mut server_w) = tokio::io::split(server_io);

        let mock_agent = tokio::spawn(async move {
            let mut r = BufReader::new(server_r);
            let mut line = String::new();
            // 1. initialize
            r.read_line(&mut line).await.unwrap();
            assert!(line.contains("\"initialize\""));
            server_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":1}}\n")
                .await
                .unwrap();
            // 2. session/new
            line.clear();
            r.read_line(&mut line).await.unwrap();
            assert!(line.contains("\"session/new\""));
            assert!(line.contains("clustivo-readonly"));
            assert!(line.contains("http://127.0.0.1:3847"));
            server_w
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"sessionId\":\"acp-sess-42\"}}\n",
                )
                .await
                .unwrap();
            // 3. session/prompt -> stream tool_call + agent_message_chunk + result
            line.clear();
            r.read_line(&mut line).await.unwrap();
            assert!(line.contains("\"session/prompt\""));
            server_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"tool_call\",\"title\":\"get_pod_triage\",\"status\":\"completed\"}}}\n")
                .await
                .unwrap();
            server_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"Pod hit OOMKilled (exit 137) \"}}}}\n")
                .await
                .unwrap();
            server_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"with Bearer sk-secret-abc123.\"}}}}\n")
                .await
                .unwrap();
            server_w
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"stopReason\":\"end_turn\"}}\n",
                )
                .await
                .unwrap();
        });

        let (tx, mut rx) = mpsc::channel(16);
        let mut client_reader = BufReader::new(client_r);
        let outcome = drive_acp_stdio_exchange(
            &AiSessionId::new("s-acp"),
            &mut client_reader,
            client_w,
            "/tmp",
            "Why did checkout-0 crash?",
            Some("http://127.0.0.1:3847"),
            Some("tok-123"),
            Some(tx),
        )
        .await
        .unwrap();
        mock_agent.await.unwrap();

        assert_eq!(outcome.remote_session_id.as_deref(), Some("acp-sess-42"));
        assert!(outcome.full_text.contains("Pod hit OOMKilled (exit 137)"));
        assert!(!outcome.full_text.contains("sk-secret-abc123"));
        assert_eq!(outcome.tool_notices.len(), 1);
        assert_eq!(outcome.tool_notices[0].0, "get_pod_triage");

        let mut received = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            received.push(ev);
        }
        assert!(
            received
                .iter()
                .any(|e| matches!(e, AiEvent::ToolCallNotice { .. }))
        );
        assert!(
            received
                .iter()
                .any(|e| matches!(e, AiEvent::TextDelta { .. }))
        );
    }

    #[tokio::test]
    async fn pi_rpc_jsonl_exchange_streams_deltas_and_tool_notices() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (client_r, client_w) = tokio::io::split(client_io);
        let (server_r, mut server_w) = tokio::io::split(server_io);

        let mock_pi = tokio::spawn(async move {
            let mut r = BufReader::new(server_r);
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            assert!(line.contains("\"type\":\"prompt\""));
            server_w
                .write_all(b"{\"type\":\"response\",\"id\":\"clustivo-1\",\"success\":true,\"data\":{\"sessionId\":\"pi-tree-9\"}}\n")
                .await
                .unwrap();
            server_w
                .write_all(b"{\"type\":\"tool_execution_start\",\"toolName\":\"read\"}\n")
                .await
                .unwrap();
            server_w
                .write_all(b"{\"type\":\"message_update\",\"assistantMessageEvent\":{\"type\":\"text_delta\",\"delta\":\"Increase memory limit to 256Mi.\"}}\n")
                .await
                .unwrap();
            server_w
                .write_all(b"{\"type\":\"agent_end\",\"sessionId\":\"pi-tree-9\"}\n")
                .await
                .unwrap();
        });

        let mut client_reader = BufReader::new(client_r);
        let outcome = drive_pi_rpc_jsonl_exchange(
            &AiSessionId::new("s-pi"),
            &mut client_reader,
            client_w,
            "Diagnose OOM",
            None,
        )
        .await
        .unwrap();
        mock_pi.await.unwrap();

        assert_eq!(outcome.remote_session_id.as_deref(), Some("pi-tree-9"));
        assert_eq!(outcome.full_text, "Increase memory limit to 256Mi.");
        assert_eq!(outcome.tool_notices.len(), 1);
    }

    #[test]
    fn claude_stream_json_parser_extracts_deltas_and_session_id() {
        let delta = parse_claude_stream_json_line(
            r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"CrashLoopBackOff detected"}}"#,
        );
        assert_eq!(
            delta,
            Some(ClaudeStreamEvent::TextDelta(
                "CrashLoopBackOff detected".to_owned()
            ))
        );
        let res = parse_claude_stream_json_line(
            r#"{"type":"result","session_id":"claude-s-77","result":"Done"}"#,
        );
        assert_eq!(
            res,
            Some(ClaudeStreamEvent::Result {
                session_id: Some("claude-s-77".to_owned()),
                text: Some("Done".to_owned()),
            })
        );
    }

    #[test]
    fn structured_proposal_parser_avoids_false_positives_and_parses_yaml_diffs() {
        let cid = ClusterId::from("prod-us-east");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout".to_owned(),
            uid: ResourceUid::from("uid-deploy-1"),
        };

        // Innocent prose mentioning "delete", "scale", "restart" must produce ZERO proposals!
        let innocent = "You asked whether you should delete this pod or scale/restart the deployment. Don't delete it yet; check OOMKilled first.";
        let empty = parse_structured_ai_proposals(
            &AiSessionId::new("s-1"),
            innocent,
            Some(&cid),
            Some(&key),
            None,
        );
        assert!(empty.is_empty(), "prose must not false-positive: {empty:?}");

        // Explicit structured clustivo-proposal block parses cleanly with Secret redaction!
        let response = r#"
Here is the recommended memory limit fix:

```clustivo-proposal
title: Raise checkout memory limit to 512Mi
action: apply_yaml
risk_tier: standard
kind: Deployment
namespace: payments
name: checkout
yaml: |
  apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: checkout
    namespace: payments
  spec:
    template:
      spec:
        containers:
          - name: api
            resources:
              limits:
                memory: 512Mi
```
"#;
        let parsed = parse_structured_ai_proposals(
            &AiSessionId::new("s-2"),
            response,
            Some(&cid),
            Some(&key),
            None,
        );
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].proposal.title,
            "Raise checkout memory limit to 512Mi"
        );
        assert!(
            parsed[0]
                .proposal
                .redacted_diff_after
                .contains("memory: 512Mi")
        );
        assert!(matches!(
            parsed[0].command,
            Some(CoreCommand::ApplyYaml {
                force_conflicts: false,
                ..
            })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acp_stdio_process_spawns_mock_script_end_to_end() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("mock-acp");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             read -r _init\n\
             printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":1}}'\n\
             read -r _new\n\
             printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"sessionId\":\"proc-s-1\"}}'\n\
             read -r _prompt\n\
             printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"Mock ACP script ok\"}}}}'\n\
             printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"stopReason\":\"end_turn\"}}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let spec = super::AiStreamLaunchSpec::acp_stdio("mock-acp", script, Vec::new());
        let out = super::run_acp_stdio_process(&AiSessionId::new("s-proc"), &spec, "hello", None)
            .await
            .unwrap();
        assert_eq!(out.remote_session_id.as_deref(), Some("proc-s-1"));
        assert_eq!(out.full_text, "Mock ACP script ok");
    }
}
