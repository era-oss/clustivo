//! Mutation safety gate: Read-Only locks, Production confirmation classification,
//! secret redaction for audit/AI/export contexts, and SQLite audit trail persistence.

use std::collections::BTreeMap;

use clustivo_platform::LocalStore;
use clustivo_types::{
    AppConfig, AppError, ClusterCatalogEntry, ClusterEnvironment, ClusterId, ClusterUserSettings,
    CoreCommand, TerminalTarget,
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
    NodeDebugShell,
    PodExec,
    PodAttach,
    ExportServiceAccountKubeconfig,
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
            Self::NodeDebugShell => "node_debug_shell",
            Self::PodExec => "pod_exec",
            Self::PodAttach => "pod_attach",
            Self::ExportServiceAccountKubeconfig => "export_service_account_kubeconfig",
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
            CoreCommand::OpenTerminal {
                target: TerminalTarget::NodeDebugShell { .. },
                ..
            } => Some(Self::NodeDebugShell),
            CoreCommand::OpenTerminal {
                target: TerminalTarget::PodExec { .. },
                ..
            } => Some(Self::PodExec),
            CoreCommand::OpenTerminal {
                target: TerminalTarget::PodAttach { .. },
                ..
            }
            | CoreCommand::AttachPod { .. } => Some(Self::PodAttach),
            CoreCommand::ExportServiceAccountKubeconfig { .. } => {
                Some(Self::ExportServiceAccountKubeconfig)
            }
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
            | Self::NodeDebugShell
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
            | Self::PodExec
            | Self::PodAttach
            | Self::ExportServiceAccountKubeconfig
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

        let yaml_name_owned: Option<String>;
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
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::NodeDebugShell {
                        node_name,
                        confirmation_name,
                        ..
                    },
                ..
            } => (Some(node_name.as_str()), confirmation_name.as_deref()),
            CoreCommand::ApplyYaml {
                cluster_id,
                yaml,
                confirmation_name,
                ..
            } => {
                yaml_name_owned = extract_yaml_object_name(yaml);
                let expected = if confirmation_name.is_some()
                    && yaml_name_owned.as_deref() == confirmation_name.as_deref()
                {
                    yaml_name_owned.as_deref()
                } else {
                    Some(cluster_id.as_str())
                };
                (expected, confirmation_name.as_deref())
            }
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
        let is_prod = Self::is_effective_production(cluster_id, config);
        if action.is_high_risk_in(is_prod) {
            let expected = resource_name.unwrap_or(cluster_id.as_str());
            if confirmation_name != Some(expected) {
                return Err(AppError::confirmation_required(format!(
                    "type `{expected}` to confirm `{}` in cluster `{cluster_id}`",
                    action.as_str()
                )));
            }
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
    /// `data:`/`stringData:` sections, flow mappings, multi-line block scalars, PEM blocks,
    /// `last-applied-configuration`, and inline credential key/value lines).
    #[must_use]
    pub fn redact_yaml_secrets(yaml: &str) -> String {
        let lines: Vec<&str> = yaml.lines().collect();
        let mut out = Vec::with_capacity(lines.len());

        // Split by `---` document boundaries so we can pre-scan each document for `kind: Secret`
        // (catching `data:` / `stringData:` even when written BEFORE `kind: Secret`).
        let mut doc_start = 0_usize;
        while doc_start < lines.len() {
            let mut doc_end = doc_start;
            while doc_end < lines.len() && !is_yaml_doc_separator(lines[doc_end]) {
                doc_end += 1;
            }
            let doc_lines = &lines[doc_start..doc_end];
            let is_secret_doc = doc_lines.iter().any(|l| is_secret_kind_line(l));
            redact_yaml_doc_lines(doc_lines, is_secret_doc, &mut out);

            if doc_end < lines.len() {
                out.push(lines[doc_end].to_owned());
                doc_start = doc_end + 1;
            } else {
                break;
            }
        }

        let mut joined = out.join("\n");
        if yaml.ends_with('\n') {
            joined.push('\n');
        }
        joined
    }

    /// Scrubs YAML secrets, PEM private key blocks, bearer/basic auth headers, JWTs,
    /// and common API token formats from free-form text (including compact JSON, env
    /// assignments, and query strings) before sending to AI models, MCP clients, or audit logs.
    #[must_use]
    pub fn redact_text_secrets(text: &str) -> String {
        let yaml_scrubbed = Self::redact_yaml_secrets(text);
        let mut out_lines = Vec::new();
        let mut in_pem_block = false;

        for line in yaml_scrubbed.lines() {
            if is_pem_private_key_begin(line) {
                in_pem_block = true;
                out_lines.push(REDACTED_MARKER.to_owned());
                if is_pem_private_key_end(line) {
                    in_pem_block = false;
                }
                continue;
            }
            if in_pem_block {
                if is_pem_private_key_end(line) {
                    in_pem_block = false;
                }
                out_lines.push(REDACTED_MARKER.to_owned());
                continue;
            }

            let scrubbed_auth = scrub_all_http_auth_schemes(line);
            let scrubbed_tokens = scrub_delimited_secret_tokens(&scrubbed_auth);
            out_lines.push(scrubbed_tokens);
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
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::NodeDebugShell {
                        node_name, image, ..
                    },
                ..
            } => (
                format!("Node/{node_name}"),
                format!("{summary} (image={image})"),
            ),
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::PodExec {
                        namespace,
                        pod,
                        container,
                        ..
                    },
                ..
            } => (
                format!("Pod/{namespace}/{pod}"),
                format!("{summary} (container={container})"),
            ),
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::PodAttach {
                        namespace,
                        pod,
                        container,
                        ..
                    },
                ..
            }
            | CoreCommand::AttachPod {
                namespace,
                pod,
                container,
                ..
            } => (
                format!("Pod/{namespace}/{pod}"),
                format!("{summary} (container={container})"),
            ),
            CoreCommand::ExportServiceAccountKubeconfig {
                namespace,
                service_account,
                expiration_seconds,
                ..
            } => (
                format!("ServiceAccount/{namespace}/{service_account}"),
                format!(
                    "{summary} (expiration_seconds={expiration_seconds}, token={REDACTED_MARKER})"
                ),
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

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if matches!(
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
            | "secretkey"
            | "private_key"
            | "privatekey"
            | "authorization"
            | "bearer"
            | "cookie"
            | "set-cookie"
            | "aws_secret_access_key"
            | "tls.key"
            | "client-key-data"
            | "ssh-privatekey"
            | ".dockerconfigjson"
            | ".dockercfg"
            | "kubeconfig"
            | "database_url"
            | "connection_string"
            | "signing_key"
            | "master_key"
            | "x-api-key"
    ) {
        return true;
    }
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("private_key")
        || lower.contains("private-key")
        || lower.contains("privatekey")
        || lower.contains("secret_key")
        || lower.contains("secret-key")
        || lower.contains("secretkey")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("access_token")
        || lower.contains("refresh_token")
        || lower.contains("id_token")
        || lower.contains("client_secret")
        || lower.contains("auth_token")
        || lower.contains("bearer_token")
        || lower.contains("signing_key")
        || lower.contains("master_key")
        || lower.contains("database_url")
        || lower.contains("connection_string")
        || lower.ends_with("_secret")
        || lower.ends_with("-secret")
        || lower.ends_with("_token")
        || lower.ends_with("-token")
        || lower.ends_with(".key")
}

fn strip_optional_diff_marker(line: &str) -> (&str, &str) {
    if let Some(rest) = line.strip_prefix('+')
        && !rest.starts_with("++")
    {
        return ("+", rest);
    }
    if let Some(rest) = line.strip_prefix('-')
        && !rest.starts_with("--")
    {
        return ("-", rest);
    }
    ("", line)
}

fn is_yaml_doc_separator(line: &str) -> bool {
    let (_, body) = strip_optional_diff_marker(line);
    body.trim() == "---"
}

fn is_secret_kind_line(line: &str) -> bool {
    let (_, body) = strip_optional_diff_marker(line);
    let trimmed = body.trim();
    trimmed.eq_ignore_ascii_case("kind: Secret")
        || trimmed.eq_ignore_ascii_case("kind: \"Secret\"")
        || trimmed.eq_ignore_ascii_case("kind: 'Secret'")
}

fn is_yaml_block_scalar_indicator(val: &str) -> bool {
    let t = val.trim();
    t.starts_with('|') || t.starts_with('>')
}

fn is_pem_private_key_begin(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----")
}

fn is_pem_private_key_end(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("-----END ") && upper.contains("PRIVATE KEY-----")
}

fn redact_last_applied_value(raw_val: &str) -> String {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return REDACTED_MARKER.to_owned();
    }
    // Unwrap YAML single/double-quoted JSON string when present.
    let candidate = if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        serde_json::from_str::<String>(trimmed)
            .unwrap_or_else(|_| trimmed[1..trimmed.len() - 1].to_owned())
    } else {
        trimmed.to_owned()
    };
    if let Ok(parsed) = serde_json::from_str::<Value>(&candidate) {
        let redacted = SafetyGuard::redact_json_secrets(&parsed);
        let serialized = redacted.to_string();
        serde_json::to_string(&serialized).unwrap_or_else(|_| REDACTED_MARKER.to_owned())
    } else {
        REDACTED_MARKER.to_owned()
    }
}

fn redact_yaml_doc_lines(doc_lines: &[&str], is_secret_doc: bool, out: &mut Vec<String>) {
    let mut secret_block_indent: Option<usize> = None;
    let mut redacted_scalar_indent: Option<usize> = None;
    let mut in_pem_block = false;

    for &line in doc_lines {
        let (diff_prefix, body) = strip_optional_diff_marker(line);
        let trimmed = body.trim();
        let indent = body.len().saturating_sub(body.trim_start().len());
        let prefix = format!("{diff_prefix}{}", &body[..indent]);

        if is_pem_private_key_begin(body) {
            in_pem_block = true;
            out.push(format!("{prefix}{REDACTED_MARKER}"));
            if is_pem_private_key_end(body) {
                in_pem_block = false;
            }
            continue;
        }
        if in_pem_block {
            if is_pem_private_key_end(body) {
                in_pem_block = false;
            }
            out.push(format!("{prefix}{REDACTED_MARKER}"));
            continue;
        }

        if let Some(scalar_indent) = redacted_scalar_indent {
            if trimmed.is_empty() || indent > scalar_indent {
                if !trimmed.is_empty() {
                    out.push(format!("{prefix}{REDACTED_MARKER}"));
                } else {
                    out.push(line.to_owned());
                }
                continue;
            }
            redacted_scalar_indent = None;
        }

        if let Some(block_indent) = secret_block_indent {
            if !trimmed.is_empty() && !trimmed.starts_with('#') && indent <= block_indent {
                secret_block_indent = None;
            } else if trimmed.is_empty() || trimmed.starts_with('#') {
                out.push(line.to_owned());
                continue;
            } else if let Some((key_part, val_part)) = trimmed.split_once(':') {
                out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
                if is_yaml_block_scalar_indicator(val_part) {
                    redacted_scalar_indent = Some(indent);
                }
                continue;
            } else {
                // Multi-line continuation inside Secret `data:` / `stringData:` must never leak.
                out.push(format!("{prefix}{REDACTED_MARKER}"));
                continue;
            }
        }

        if is_secret_doc && let Some((key_part, val_part)) = trimmed.split_once(':') {
            let key_clean = key_part.trim().trim_matches('"').trim_matches('\'');
            if key_clean == "data" || key_clean == "stringData" {
                let val_trimmed = val_part.trim();
                if val_trimmed.is_empty() || val_trimmed.starts_with('#') {
                    secret_block_indent = Some(indent);
                    out.push(line.to_owned());
                    continue;
                }
                // Flow mapping (`data: { password: "secret" }`) or inline value
                if val_trimmed != "{}" && val_trimmed != "null" && val_trimmed != "~" {
                    out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
                    if is_yaml_block_scalar_indicator(val_trimmed) {
                        redacted_scalar_indent = Some(indent);
                    }
                    continue;
                }
            }
        }

        if let Some((key_part, val_part)) = trimmed.split_once(':') {
            let key_clean = key_part.trim().trim_matches('"').trim_matches('\'');
            let val_trimmed = val_part.trim();
            if key_clean == "kubectl.kubernetes.io/last-applied-configuration" {
                if is_yaml_block_scalar_indicator(val_trimmed) {
                    out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
                    redacted_scalar_indent = Some(indent);
                } else {
                    let redacted_val = redact_last_applied_value(val_trimmed);
                    out.push(format!("{prefix}{key_part}: {redacted_val}"));
                }
                continue;
            }
            if is_sensitive_key(key_clean)
                && !val_trimmed.is_empty()
                && !val_trimmed.starts_with('#')
            {
                out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
                if is_yaml_block_scalar_indicator(val_trimmed) {
                    redacted_scalar_indent = Some(indent);
                }
                continue;
            }
        }

        out.push(line.to_owned());
    }
}

fn scrub_all_http_auth_schemes(line: &str) -> String {
    let mut out = line.to_owned();
    for scheme in ["bearer ", "basic "] {
        let mut search_from = 0_usize;
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(rel_idx) = lower[search_from..].find(scheme) else {
                break;
            };
            let idx = search_from + rel_idx;
            let after = idx + scheme.len();
            if after >= out.len() {
                break;
            }
            let end = out[after..]
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '&' | '\\' | '<' | '>'
                        )
                })
                .map_or(out.len(), |rel| after + rel);
            if end > after {
                if &out[after..end] != REDACTED_MARKER {
                    out.replace_range(after..end, REDACTED_MARKER);
                    search_from = after + REDACTED_MARKER.len();
                } else {
                    search_from = end;
                }
            } else {
                search_from = after;
            }
        }
    }
    out
}

fn is_secret_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '=' | ':'
                | '"'
                | '\''
                | '&'
                | '?'
                | ','
                | ';'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
        )
}

fn scrub_delimited_secret_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut prev_key: Option<String> = None;
    let mut last_delim: Option<char> = None;
    let mut idx = 0_usize;

    while idx < line.len() {
        let Some(ch) = line[idx..].chars().next() else {
            break;
        };
        if is_secret_delimiter(ch) {
            out.push(ch);
            if matches!(ch, '=' | ':') {
                last_delim = Some(ch);
            } else if !ch.is_whitespace() && !matches!(ch, '"' | '\'') {
                prev_key = None;
                last_delim = Some(ch);
            }
            idx += ch.len_utf8();
            continue;
        }

        let start = idx;
        while let Some(c) = line[idx..].chars().next() {
            if is_secret_delimiter(c) {
                break;
            }
            idx += c.len_utf8();
        }
        let tok = &line[start..idx];

        let should_redact_by_key = matches!(last_delim, Some('=' | ':'))
            && prev_key.as_deref().is_some_and(is_sensitive_key)
            && !tok.is_empty()
            && tok != REDACTED_MARKER
            && tok != "null"
            && tok != "true"
            && tok != "false";

        if looks_like_inline_secret_token(tok) || should_redact_by_key {
            out.push_str(REDACTED_MARKER);
            prev_key = None;
            last_delim = None;
        } else {
            out.push_str(tok);
            prev_key = Some(tok.to_owned());
            last_delim = None;
        }
    }
    out
}

fn extract_yaml_object_name(yaml: &str) -> Option<String> {
    let mut in_metadata = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed == "---" && in_metadata {
            break;
        }
        if indent == 0 {
            in_metadata = trimmed == "metadata:";
        } else if in_metadata && let Some(v) = trimmed.strip_prefix("name:") {
            let name = v.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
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
