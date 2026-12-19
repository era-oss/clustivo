//! Mutation safety gate: Read-Only locks, Production confirmation classification,
//! secret redaction for audit/AI/export contexts, and SQLite audit trail persistence.

use std::collections::BTreeMap;

use clustivo_platform::LocalStore;
use clustivo_types::{
    AppConfig, AppError, ClusterCatalogEntry, ClusterEnvironment, ClusterId, ClusterUserSettings,
    CoreCommand,
};
use serde_json::Value;

/// Placeholder replacing sensitive values after redaction.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Destructive-action risk tier used by UI confirmation dialogs and `SafetyGuard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfirmationLevel {
    /// Read-only inspection, watch, log streaming, dry-run diff, or metrics polling.
    SafeRead,
    /// Non-destructive or reversible mutation allowed after standard UI confirmation.
    StandardMutation,
    /// Destructive or high-impact mutation requiring explicit resource-name confirmation.
    HighRiskConfirmationRequired,
}

/// Complete taxonomy of cluster-mutating actions enforced by [`SafetyGuard`].
///
/// Includes current [`CoreCommand`] mutations as well as operational actions wired in later
/// stages (`Cordon`, `Drain`, `Evict`, `SecretEdit`, Helm lifecycle, and GitOps reconcile).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MutationAction {
    ApplyYaml { force_conflicts: bool },
    ScaleWorkload,
    RolloutRestart,
    DeleteResource { force: bool },
    ForceFinalize,
    CordonNode,
    DrainNode,
    EvictPod,
    SecretEdit,
    HelmInstall,
    HelmUpgrade,
    HelmRollback,
    HelmUninstall,
    GitOpsReconcile,
}

impl MutationAction {
    /// Stable lowercase action label persisted into the SQLite audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApplyYaml { .. } => "apply_yaml",
            Self::ScaleWorkload => "scale_workload",
            Self::RolloutRestart => "rollout_restart",
            Self::DeleteResource { force: true } => "force_delete_resource",
            Self::DeleteResource { force: false } => "delete_resource",
            Self::ForceFinalize => "force_finalize",
            Self::CordonNode => "cordon_node",
            Self::DrainNode => "drain_node",
            Self::EvictPod => "evict_pod",
            Self::SecretEdit => "secret_edit",
            Self::HelmInstall => "helm_install",
            Self::HelmUpgrade => "helm_upgrade",
            Self::HelmRollback => "helm_rollback",
            Self::HelmUninstall => "helm_uninstall",
            Self::GitOpsReconcile => "gitops_reconcile",
        }
    }

    /// Maps a mutating [`CoreCommand`] into its corresponding [`MutationAction`].
    #[must_use]
    pub const fn from_command(cmd: &CoreCommand) -> Option<Self> {
        match cmd {
            CoreCommand::ApplyYaml {
                force_conflicts, ..
            } => Some(Self::ApplyYaml {
                force_conflicts: *force_conflicts,
            }),
            CoreCommand::ScaleWorkload { .. } => Some(Self::ScaleWorkload),
            CoreCommand::RolloutRestart { .. } => Some(Self::RolloutRestart),
            CoreCommand::DeleteResource { force, .. } => {
                Some(Self::DeleteResource { force: *force })
            }
            CoreCommand::ForceFinalize { .. } => Some(Self::ForceFinalize),
            CoreCommand::CordonNode { .. }
            | CoreCommand::UncordonNode { .. }
            | CoreCommand::PatchNodeTaintsLabels { .. } => Some(Self::CordonNode),
            CoreCommand::DrainNode { options, .. } if !options.dry_run => Some(Self::DrainNode),
            CoreCommand::EvictPod { .. } => Some(Self::EvictPod),
            CoreCommand::PatchSecretData { .. } => Some(Self::SecretEdit),
            CoreCommand::RolloutPause { .. }
            | CoreCommand::RolloutResume { .. }
            | CoreCommand::RolloutRollback { .. }
            | CoreCommand::TriggerCronJob { .. }
            | CoreCommand::SuspendJobOrCronJob { .. } => Some(Self::RolloutRestart),
            CoreCommand::ResizePvc { .. }
            | CoreCommand::SetDefaultIngressClass { .. }
            | CoreCommand::AttachEphemeralContainer { .. } => Some(Self::ApplyYaml {
                force_conflicts: false,
            }),
            CoreCommand::HelmInstall(spec) if !spec.dry_run => Some(Self::HelmInstall),
            CoreCommand::HelmUpgrade(spec) if !spec.dry_run => Some(Self::HelmUpgrade),
            CoreCommand::HelmRollback { .. } => Some(Self::HelmRollback),
            CoreCommand::HelmUninstall { .. } => Some(Self::HelmUninstall),
            CoreCommand::GitOpsSync { options, .. } if !options.dry_run => {
                Some(Self::GitOpsReconcile)
            }
            CoreCommand::GitOpsReconcile { .. } | CoreCommand::GitOpsSuspend { .. } => {
                Some(Self::GitOpsReconcile)
            }
            _ => None,
        }
    }

    /// Returns `true` when this action is inherently high-risk and demands typed confirmation
    /// (always on Production clusters, or for destructive force operations everywhere).
    #[must_use]
    pub const fn is_high_risk_in(self, is_production: bool) -> bool {
        match self {
            Self::DeleteResource { force: true } | Self::ForceFinalize => true,
            Self::DeleteResource { force: false }
            | Self::DrainNode
            | Self::HelmUninstall
            | Self::ApplyYaml {
                force_conflicts: true,
            } => is_production,
            Self::ApplyYaml {
                force_conflicts: false,
            }
            | Self::ScaleWorkload
            | Self::RolloutRestart
            | Self::CordonNode
            | Self::EvictPod
            | Self::SecretEdit
            | Self::HelmInstall
            | Self::HelmUpgrade
            | Self::HelmRollback
            | Self::GitOpsReconcile => false,
        }
    }
}

/// Centralized mutation safety gate enforcing global/per-cluster Read-Only locks,
/// destructive-action confirmation tiers, secret redaction, and SQLite audit logging.
#[derive(Debug, Default)]
pub struct SafetyGuard;

impl SafetyGuard {
    /// Returns `true` if a cluster/context name contains a production environment token
    /// (`prod`, `production`, `prd`, or `live`) delimited by `-`, `_`, `.`, `/`, `:`, or whitespace.
    #[must_use]
    pub fn is_production_cluster_name(name: &str) -> bool {
        name.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|tok| !tok.is_empty())
            .any(|tok| {
                tok.eq_ignore_ascii_case("prod")
                    || tok.eq_ignore_ascii_case("production")
                    || tok.eq_ignore_ascii_case("prd")
                    || tok.eq_ignore_ascii_case("live")
            })
    }

    /// Returns `true` when `cluster_id` is explicitly configured as Production, or has no
    /// explicit override and its name matches [`Self::is_production_cluster_name`].
    #[must_use]
    pub fn is_effective_production(cluster_id: &ClusterId, config: &AppConfig) -> bool {
        if let Some(ov) = config.cluster_overrides.get(cluster_id) {
            ov.environment == ClusterEnvironment::Production
        } else {
            Self::is_production_cluster_name(cluster_id.as_str())
        }
    }

    /// Returns `true` when mutations are blocked globally, explicitly locked read-only for
    /// `cluster_id`, or auto-locked read-only because `cluster_id` is an unconfigured Production
    /// cluster (keeping dev/local clusters writable by default).
    #[must_use]
    pub fn is_effective_read_only(cluster_id: &ClusterId, config: &AppConfig) -> bool {
        if config.global_read_only {
            return true;
        }
        if let Some(ov) = config.cluster_overrides.get(cluster_id) {
            ov.read_only
        } else {
            Self::is_production_cluster_name(cluster_id.as_str())
        }
    }

    /// Auto-detects Production clusters discovered in `entries` into per-cluster
    /// `environment = Production` + `read_only = true` inside `config.cluster_overrides`
    /// (without overwriting existing user overrides). Dev/local clusters remain writable by default.
    ///
    /// Returns `true` if `config` was modified.
    pub fn apply_auto_prod_defaults(
        config: &mut AppConfig,
        entries: &[ClusterCatalogEntry],
    ) -> bool {
        let mut changed = false;
        for entry in entries {
            if config.cluster_overrides.contains_key(&entry.cluster_id) {
                continue;
            }
            let looks_prod = Self::is_production_cluster_name(&entry.context_name)
                || Self::is_production_cluster_name(&entry.cluster_name)
                || Self::is_production_cluster_name(&entry.display_name)
                || Self::is_production_cluster_name(entry.cluster_id.as_str());
            if looks_prod {
                config.cluster_overrides.insert(
                    entry.cluster_id.clone(),
                    ClusterUserSettings {
                        environment: ClusterEnvironment::Production,
                        read_only: true,
                        ..ClusterUserSettings::default()
                    },
                );
                changed = true;
            }
        }
        changed
    }

    /// Classifies `cmd` into a [`ConfirmationLevel`] under `config`.
    #[must_use]
    pub fn classify_command(cmd: &CoreCommand, config: &AppConfig) -> ConfirmationLevel {
        let Some(action) = MutationAction::from_command(cmd) else {
            return ConfirmationLevel::SafeRead;
        };
        let is_prod = cmd
            .target_cluster_id()
            .is_some_and(|cid| Self::is_effective_production(cid, config));
        if action.is_high_risk_in(is_prod) {
            ConfirmationLevel::HighRiskConfirmationRequired
        } else {
            ConfirmationLevel::StandardMutation
        }
    }

    /// Validates `cmd` against `config` before any cluster mutation may execute.
    ///
    /// - Blocks **all** mutating commands when `global_read_only` or per-cluster `read_only` is set.
    /// - Permits read-only inspection, logs, metrics, and `DryRunApplyYaml` even in Read-Only mode.
    /// - Enforces typed `confirmation_name` matching `key.name` for `DeleteResource` and
    ///   `ForceFinalize` in Production-tagged clusters.
    pub fn check_command(cmd: &CoreCommand, config: &AppConfig) -> Result<(), AppError> {
        let Some(action) = MutationAction::from_command(cmd) else {
            return Ok(());
        };
        let Some(cid) = cmd.target_cluster_id() else {
            if config.global_read_only {
                return Err(AppError::read_only_blocked(format!(
                    "mutation `{}` blocked: global read-only mode is enabled",
                    action.as_str()
                )));
            }
            return Ok(());
        };

        let (resource_name, confirmation_name) = match cmd {
            CoreCommand::DeleteResource {
                key,
                confirmation_name,
                ..
            }
            | CoreCommand::ForceFinalize {
                key,
                confirmation_name,
            } => (Some(key.name.as_str()), confirmation_name.as_deref()),
            CoreCommand::DrainNode {
                node_name,
                confirmation_name,
                ..
            } => (Some(node_name.as_str()), confirmation_name.as_deref()),
            CoreCommand::HelmUninstall {
                release_name,
                confirmation_name,
                ..
            } => (Some(release_name.as_str()), confirmation_name.as_deref()),
            CoreCommand::ScaleWorkload { key, .. } | CoreCommand::RolloutRestart { key } => {
                (Some(key.name.as_str()), None)
            }
            _ => (None, None),
        };

        Self::check_mutation_action(action, cid, resource_name, confirmation_name, config)
    }

    /// Validates any [`MutationAction`] (including future commands such as `CordonNode`,
    /// `DrainNode`, `EvictPod`, `SecretEdit`, Helm lifecycle, and `GitOpsReconcile`)
    /// against Read-Only locks and Production confirmation rules.
    pub fn check_mutation_action(
        action: MutationAction,
        cluster_id: &ClusterId,
        resource_name: Option<&str>,
        confirmation_name: Option<&str>,
        config: &AppConfig,
    ) -> Result<(), AppError> {
        if config.global_read_only {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: global read-only mode is enabled",
                action.as_str()
            )));
        }
        if Self::is_effective_read_only(cluster_id, config) {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: cluster `{cluster_id}` is in read-only mode",
                action.as_str()
            )));
        }
        if Self::is_effective_production(cluster_id, config)
            && matches!(
                action,
                MutationAction::DeleteResource { .. }
                    | MutationAction::ForceFinalize
                    | MutationAction::DrainNode
                    | MutationAction::HelmUninstall
            )
            && let Some(expected) = resource_name
            && confirmation_name != Some(expected)
        {
            return Err(AppError::confirmation_required(format!(
                "type `{expected}` to confirm `{}` in Production cluster `{cluster_id}`",
                action.as_str()
            )));
        }
        Ok(())
    }

    /// Redacts a single secret string value for audit logs, exports, and AI contexts.
    #[must_use]
    pub fn redact_secret_value(_raw: &str) -> String {
        REDACTED_MARKER.to_owned()
    }

    /// Returns a copy of `data` with every secret value replaced by [`REDACTED_MARKER`].
    #[must_use]
    pub fn redact_secret_map(data: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        data.keys()
            .map(|k| (k.clone(), REDACTED_MARKER.to_owned()))
            .collect()
    }

    /// Recursively redacts Kubernetes `Secret` payloads (`data`, `stringData`) and
    /// credential-like fields from JSON objects before auditing or exporting.
    #[must_use]
    pub fn redact_json_secrets(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let is_secret_kind = map
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.eq_ignore_ascii_case("Secret"));

                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if is_secret_kind && (k == "data" || k == "stringData") {
                        out.insert(k.clone(), redact_object_leaves(v));
                    } else if k == "kubectl.kubernetes.io/last-applied-configuration"
                        && let Some(raw_str) = v.as_str()
                    {
                        if let Ok(parsed) = serde_json::from_str::<Value>(raw_str) {
                            let redacted = Self::redact_json_secrets(&parsed);
                            out.insert(k.clone(), Value::String(redacted.to_string()));
                        } else {
                            out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                        }
                    } else if is_sensitive_key(k) && v.is_string() {
                        out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                    } else {
                        out.insert(k.clone(), Self::redact_json_secrets(v));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(Self::redact_json_secrets).collect())
            }
            other => other.clone(),
        }
    }

    /// Redacts secret values inside a YAML manifest or diff string (`kind: Secret`
    /// `data:`/`stringData:` sections and inline credential key/value lines).
    #[must_use]
    pub fn redact_yaml_secrets(yaml: &str) -> String {
        let mut out = Vec::new();
        let mut is_secret_doc = false;
        let mut secret_block_indent: Option<usize> = None;

        for line in yaml.lines() {
            let trimmed = line.trim();
            if trimmed == "---" {
                is_secret_doc = false;
                secret_block_indent = None;
                out.push(line.to_owned());
                continue;
            }

            let indent = line.len().saturating_sub(line.trim_start().len());
            if let Some(block_indent) = secret_block_indent {
                if !trimmed.is_empty() && !trimmed.starts_with('#') && indent <= block_indent {
                    secret_block_indent = None;
                } else if let Some((key_part, _)) = trimmed.split_once(':') {
                    let prefix = &line[..indent];
                    out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
                    continue;
                } else {
                    out.push(line.to_owned());
                    continue;
                }
            }

            if trimmed.eq_ignore_ascii_case("kind: Secret")
                || trimmed.eq_ignore_ascii_case("kind: \"Secret\"")
                || trimmed.eq_ignore_ascii_case("kind: 'Secret'")
            {
                is_secret_doc = true;
                out.push(line.to_owned());
                continue;
            }

            if is_secret_doc && (trimmed == "data:" || trimmed == "stringData:") {
                secret_block_indent = Some(indent);
                out.push(line.to_owned());
                continue;
            }

            if let Some((key_part, val_part)) = trimmed.split_once(':') {
                let key_clean = key_part.trim().trim_matches('"').trim_matches('\'');
                let val_trimmed = val_part.trim();
                if is_sensitive_key(key_clean)
                    && !val_trimmed.is_empty()
                    && !val_trimmed.starts_with('#')
                {
                    let prefix = &line[..indent];
                    out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
                    continue;
                }
            }

            out.push(line.to_owned());
        }

        let mut joined = out.join("\n");
        if yaml.ends_with('\n') {
            joined.push('\n');
        }
        joined
    }

    /// Scrubs YAML secrets, bearer tokens, JWTs, and common API token formats from free-form text
    /// before sending to AI models, MCP clients, or persisting to audit logs.
    #[must_use]
    pub fn redact_text_secrets(text: &str) -> String {
        let yaml_scrubbed = Self::redact_yaml_secrets(text);
        let mut out_lines = Vec::new();
        for line in yaml_scrubbed.lines() {
            let scrubbed_words: Vec<String> = line
                .split(' ')
                .map(|token| {
                    let clean = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
                    if looks_like_inline_secret_token(clean) {
                        REDACTED_MARKER.to_owned()
                    } else {
                        token.to_owned()
                    }
                })
                .collect();
            let mut joined = scrubbed_words.join(" ");
            // Scrub `Bearer <anything>` case-insensitively
            let lower = joined.to_ascii_lowercase();
            if let Some(idx) = lower.find("bearer ") {
                let after = idx + "bearer ".len();
                let end = joined[after..]
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ','))
                    .map_or(joined.len(), |rel| after + rel);
                if end > after {
                    joined.replace_range(after..end, REDACTED_MARKER);
                }
            }
            out_lines.push(joined);
        }
        let mut res = out_lines.join("\n");
        if text.ends_with('\n') {
            res.push('\n');
        }
        res
    }

    /// Writes a redacted mutation audit record to `store` when `cmd` is a cluster mutation.
    /// Returns `Ok(Some(row_id))` when an entry was persisted, or `Ok(None)` for read commands.
    pub fn record_mutation_audit(
        store: &LocalStore,
        cmd: &CoreCommand,
        summary: &str,
        now_epoch_ms: i64,
    ) -> Result<Option<i64>, AppError> {
        let Some(action) = MutationAction::from_command(cmd) else {
            return Ok(None);
        };
        let Some(cid) = cmd.target_cluster_id() else {
            return Ok(None);
        };
        let (object_ref, raw_diff) = match cmd {
            CoreCommand::ApplyYaml {
                yaml,
                force_conflicts,
                ..
            } => (
                extract_yaml_object_ref(yaml).unwrap_or_else(|| "yaml-manifest".to_owned()),
                format!(
                    "{summary} (force_conflicts={force_conflicts})\n{}",
                    Self::redact_yaml_secrets(yaml)
                ),
            ),
            CoreCommand::ScaleWorkload { key, replicas } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (target_replicas={replicas})"),
            ),
            CoreCommand::RolloutRestart { key }
            | CoreCommand::RolloutPause { key }
            | CoreCommand::RolloutResume { key }
            | CoreCommand::TriggerCronJob { key }
            | CoreCommand::SetDefaultIngressClass { key }
            | CoreCommand::ForceFinalize { key, .. } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::RolloutRollback { key, to_revision } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (to_revision={to_revision:?})"),
            ),
            CoreCommand::SuspendJobOrCronJob { key, suspend } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (suspend={suspend})"),
            ),
            CoreCommand::EvictPod { key, .. } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::ResizePvc { key, new_size } => (
                format!("PersistentVolumeClaim/{}", key.display_qualified()),
                format!("{summary} (new_size={new_size})"),
            ),
            CoreCommand::PatchSecretData { key, entries } => {
                let updated_keys: Vec<&str> = entries
                    .iter()
                    .filter(|e| !e.delete)
                    .map(|e| e.key.as_str())
                    .collect();
                let deleted_keys: Vec<&str> = entries
                    .iter()
                    .filter(|e| e.delete)
                    .map(|e| e.key.as_str())
                    .collect();
                (
                    format!("Secret/{}", key.display_qualified()),
                    format!(
                        "{summary} (updated_keys={updated_keys:?}, deleted_keys={deleted_keys:?}, values={REDACTED_MARKER})"
                    ),
                )
            }
            CoreCommand::DeleteResource { key, force, .. } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (force={force})"),
            ),
            CoreCommand::CordonNode { node_name, .. }
            | CoreCommand::UncordonNode { node_name, .. }
            | CoreCommand::DrainNode { node_name, .. }
            | CoreCommand::PatchNodeTaintsLabels { node_name, .. } => (
                format!("Node/{node_name}"),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::AttachEphemeralContainer { key, spec } => (
                format!("Pod/{}", key.display_qualified()),
                format!("{summary} (container={}, image={})", spec.name, spec.image),
            ),
            CoreCommand::HelmInstall(spec) => (
                format!("HelmRelease/{}/{}", spec.namespace, spec.release_name),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::HelmUpgrade(spec) => (
                format!("HelmRelease/{}/{}", spec.namespace, spec.release_name),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::HelmRollback {
                namespace,
                release_name,
                revision,
                ..
            } => (
                format!("HelmRelease/{namespace}/{release_name}"),
                format!("{summary} (revision={revision})"),
            ),
            CoreCommand::HelmUninstall {
                namespace,
                release_name,
                keep_history,
                ..
            } => (
                format!("HelmRelease/{namespace}/{release_name}"),
                format!("{summary} (keep_history={keep_history})"),
            ),
            CoreCommand::GitOpsSync { key, .. }
            | CoreCommand::GitOpsReconcile { key, .. }
            | CoreCommand::GitOpsSuspend { key, .. } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            _ => return Ok(None),
        };

        let row_id =
            store.record_audit(cid, action.as_str(), &object_ref, &raw_diff, now_epoch_ms)?;
        Ok(Some(row_id))
    }

    /// Writes a custom redacted audit entry directly to `store`.
    pub fn record_action_audit(
        store: &LocalStore,
        cluster_id: &ClusterId,
        action: MutationAction,
        object_ref: &str,
        diff_summary: &str,
        now_epoch_ms: i64,
    ) -> Result<i64, AppError> {
        let sanitized = Self::redact_yaml_secrets(diff_summary);
        store.record_audit(
            cluster_id,
            action.as_str(),
            object_ref,
            &sanitized,
            now_epoch_ms,
        )
    }
}

fn redact_object_leaves(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.keys()
                .map(|k| (k.clone(), Value::String(REDACTED_MARKER.to_owned())))
                .collect(),
        ),
        Value::Null => Value::Null,
        _ => Value::String(REDACTED_MARKER.to_owned()),
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "client_secret"
            | "api_key"
            | "apikey"
            | "secret"
            | "secret_key"
            | "private_key"
            | "authorization"
            | "bearer"
            | "aws_secret_access_key"
    )
}

fn extract_yaml_object_ref(yaml: &str) -> Option<String> {
    let mut kind: Option<String> = None;
    let mut name: Option<String> = None;
    let mut namespace: Option<String> = None;
    let mut in_metadata = false;

    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed == "---" && kind.is_some() && name.is_some() {
            break;
        }
        if indent == 0 {
            in_metadata = trimmed == "metadata:";
            if let Some(v) = trimmed.strip_prefix("kind:") {
                kind = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        } else if in_metadata {
            if let Some(v) = trimmed.strip_prefix("name:") {
                name = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            } else if let Some(v) = trimmed.strip_prefix("namespace:") {
                namespace = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        }
    }

    match (kind, namespace, name) {
        (Some(k), Some(ns), Some(n)) => Some(format!("{k}/{ns}/{n}")),
        (Some(k), None, Some(n)) => Some(format!("{k}/{n}")),
        _ => None,
    }
}

fn looks_like_inline_secret_token(tok: &str) -> bool {
    if tok.len() < 12 {
        return false;
    }
    if tok.starts_with("sk-")
        || tok.starts_with("sk_live_")
        || tok.starts_with("sk_test_")
        || tok.starts_with("ghp_")
        || tok.starts_with("gho_")
        || tok.starts_with("github_pat_")
        || tok.starts_with("AKIA")
        || tok.starts_with("xoxb-")
        || tok.starts_with("xoxp-")
    {
        return true;
    }
    // JWT heuristic: `eyJ<b64>.<b64>.<b64>`
    if tok.starts_with("eyJ") {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| p.len() >= 8) {
            return true;
        }
    }
    false
}
