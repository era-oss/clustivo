//! Sanitized Workspace Preset Bundle export & import (`F-16.4`).
//!
//! Exports only team-shareable preferences (aliases, custom label columns, sanitized external
//! link templates, PromQL snippets, validated plugins, guardrail policy packs, application
//! projects, and keymaps). Strips ALL kubeconfig paths, secrets, tokens, credentials,
//! embedded URL userinfo/query tokens, and OS Keychain references.

use std::sync::atomic::{AtomicU64, Ordering};

use clustivo_platform::{
    KeymapsFile, LocalStore, PluginsFile, PoliciesFile, PromQlFile, StandardPaths,
    load_keymaps_or_default, load_plugins_or_default, load_policies_or_default,
    load_promql_snippets_or_default, read_toml_or_default, save_config_atomic, save_keymaps_atomic,
    save_plugins_atomic, save_policies_atomic, save_promql_snippets_atomic, write_toml_atomic,
};
use clustivo_types::{AppConfig, AppError, ExternalLinkTemplate, WorkspacePresetBundle};

use crate::plugins::validate_plugin;
use crate::safety::SafetyGuard;

static PRESET_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Strips embedded userinfo (`user:pass@`) and sensitive query parameters (`token=`, `api_key=`,
/// `password=`, `secret=`, `auth=`) from an external observability URL template.
#[must_use]
pub fn sanitize_url_template(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip embedded userinfo after `://`
    let without_userinfo = if let Some(scheme_end) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_end + 3..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            format!(
                "{}://{}{}",
                &trimmed[..scheme_end],
                &authority[at_pos + 1..],
                &after_scheme[authority_end..]
            )
        } else {
            trimmed.to_owned()
        }
    } else {
        trimmed.to_owned()
    };

    let Some((base, query)) = without_userinfo.split_once('?') else {
        return without_userinfo;
    };
    let safe_params: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            !matches!(
                key.as_str(),
                "token"
                    | "access_token"
                    | "api_key"
                    | "apikey"
                    | "key"
                    | "password"
                    | "passwd"
                    | "secret"
                    | "authorization"
                    | "auth"
            )
        })
        .collect();
    if safe_params.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", safe_params.join("&"))
    }
}

/// Checks whether a serialized TOML workspace preset contains any forbidden secret or credential keys.
#[must_use]
pub fn contains_forbidden_secret_fields(raw_toml: &str) -> bool {
    let lower = raw_toml.to_ascii_lowercase();
    lower.contains("keychain_secret_ref")
        || lower.contains("keychain_api_key_ref")
        || lower.contains("kubeconfig_paths")
        || lower.contains("authorization:")
        || lower.contains("bearer ")
        || lower.contains("sk_live_")
        || lower.contains("ghp_")
        || lower.contains("akia")
}

/// Builds and serializes a strictly sanitized [`WorkspacePresetBundle`] into pretty TOML.
pub fn export_workspace_preset(
    name: &str,
    config: &AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    now_epoch_ms: i64,
) -> Result<(WorkspacePresetBundle, String), AppError> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(AppError::validation(
            "workspace preset name cannot be empty",
        ));
    }

    let sanitized_links: Vec<ExternalLinkTemplate> = config
        .external_links
        .iter()
        .map(|link| ExternalLinkTemplate {
            id: link.id.clone(),
            name: link.name.clone(),
            kind: link.kind,
            url_template: sanitize_url_template(&link.url_template),
        })
        .collect();

    let promql_snippets = load_promql_snippets_or_default(paths)
        .map(|f| f.snippets)
        .unwrap_or_default();
    let plugins = load_plugins_or_default(paths)
        .map(|f| {
            f.plugins
                .into_iter()
                .map(|mut p| {
                    p.args = p
                        .args
                        .into_iter()
                        .map(|a| SafetyGuard::redact_text_secrets(&a))
                        .collect();
                    p
                })
                .collect()
        })
        .unwrap_or_default();
    let policy_packs = load_policies_or_default(paths)
        .map(|f| f.packs)
        .unwrap_or_default();
    let keymaps = load_keymaps_or_default(paths)
        .map(|f| f.keymaps)
        .unwrap_or_default();

    let mut app_projects = store.list_app_projects().unwrap_or_default();
    if app_projects.is_empty() {
        app_projects.clone_from(&config.app_projects);
    }

    let bundle = WorkspacePresetBundle {
        schema_version: 1,
        name: clean_name.to_owned(),
        exported_at_epoch_ms: now_epoch_ms,
        aliases: config.aliases.clone(),
        custom_label_columns: config.custom_label_columns.clone(),
        external_links: sanitized_links,
        promql_snippets,
        plugins,
        policy_packs,
        app_projects,
        keymaps,
        sanitized: true,
    };

    let toml_content = serialize_bundle_to_toml(&bundle)?;
    if contains_forbidden_secret_fields(&toml_content) {
        return Err(AppError::validation(
            "exported workspace preset failed secret sanitization check",
        ));
    }
    Ok((bundle, toml_content))
}

/// Validates and merges a sanitized TOML [`WorkspacePresetBundle`] into local workspace state
/// without overwriting cluster credentials, kubeconfig paths, or read-only safety locks.
pub fn import_workspace_preset(
    toml_content: &str,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    persist_files: bool,
) -> Result<(WorkspacePresetBundle, String), AppError> {
    if toml_content.trim().is_empty() {
        return Err(AppError::validation("workspace preset TOML is empty"));
    }
    let mut bundle = parse_bundle_from_toml(toml_content)?;
    if bundle.schema_version != 1 {
        return Err(AppError::validation(format!(
            "unsupported workspace preset schema_version: {}",
            bundle.schema_version
        )));
    }

    // Re-sanitize imported external links & validate plugins defensively.
    for link in &mut bundle.external_links {
        link.url_template = sanitize_url_template(&link.url_template);
    }
    for plugin in &bundle.plugins {
        validate_plugin(plugin)?;
    }

    // Non-destructive merge into AppConfig (never touches global_read_only, cluster_overrides,
    // kubeconfig_paths, network_profiles, ai_config, or mcp_config).
    for (k, v) in &bundle.aliases {
        config.aliases.insert(k.clone(), v.clone());
    }
    for (kind, cols) in &bundle.custom_label_columns {
        let entry = config.custom_label_columns.entry(kind.clone()).or_default();
        for col in cols {
            if !entry.contains(col) {
                entry.push(col.clone());
            }
        }
    }
    for link in &bundle.external_links {
        if let Some(existing) = config.external_links.iter_mut().find(|l| l.id == link.id) {
            *existing = link.clone();
        } else {
            config.external_links.push(link.clone());
        }
    }
    for project in &bundle.app_projects {
        store.upsert_app_project(project)?;
        if let Some(existing) = config.app_projects.iter_mut().find(|p| p.id == project.id) {
            *existing = project.clone();
        } else {
            config.app_projects.push(project.clone());
        }
    }

    if persist_files {
        save_config_atomic(paths, config)?;
        if !bundle.promql_snippets.is_empty() {
            let mut file = load_promql_snippets_or_default(paths).unwrap_or_default();
            for snip in &bundle.promql_snippets {
                if let Some(pos) = file.snippets.iter().position(|s| s.id == snip.id) {
                    file.snippets[pos] = snip.clone();
                } else {
                    file.snippets.push(snip.clone());
                }
            }
            save_promql_snippets_atomic(
                paths,
                &PromQlFile {
                    snippets: file.snippets,
                },
            )?;
        }
        if !bundle.plugins.is_empty() {
            let mut file = load_plugins_or_default(paths).unwrap_or_default();
            for p in &bundle.plugins {
                if let Some(pos) = file.plugins.iter().position(|x| x.id == p.id) {
                    file.plugins[pos] = p.clone();
                } else {
                    file.plugins.push(p.clone());
                }
            }
            save_plugins_atomic(
                paths,
                &PluginsFile {
                    plugins: file.plugins,
                },
            )?;
        }
        if !bundle.policy_packs.is_empty() {
            let mut file = load_policies_or_default(paths).unwrap_or_default();
            for pack in &bundle.policy_packs {
                if let Some(pos) = file.packs.iter().position(|x| x.id == pack.id) {
                    file.packs[pos] = pack.clone();
                } else {
                    file.packs.push(pack.clone());
                }
            }
            save_policies_atomic(paths, &PoliciesFile { packs: file.packs })?;
        }
        if !bundle.keymaps.is_empty() {
            let mut file = load_keymaps_or_default(paths).unwrap_or_default();
            for km in &bundle.keymaps {
                if let Some(pos) = file.keymaps.iter().position(|x| x.action == km.action) {
                    file.keymaps[pos] = km.clone();
                } else {
                    file.keymaps.push(km.clone());
                }
            }
            save_keymaps_atomic(
                paths,
                &KeymapsFile {
                    keymaps: file.keymaps,
                },
            )?;
        }
    }

    let summary = format!(
        "Imported preset `{}` ({} aliases, {} links, {} snippets, {} plugins, {} policy packs, {} projects)",
        bundle.name,
        bundle.aliases.len(),
        bundle.external_links.len(),
        bundle.promql_snippets.len(),
        bundle.plugins.len(),
        bundle.policy_packs.len(),
        bundle.app_projects.len(),
    );
    Ok((bundle, summary))
}

fn serialize_bundle_to_toml(bundle: &WorkspacePresetBundle) -> Result<String, AppError> {
    let seq = PRESET_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = std::env::temp_dir().join(format!(
        "clustivo-preset-export-{}-{seq}.toml",
        std::process::id()
    ));
    write_toml_atomic(&tmp_path, bundle)?;
    let content = std::fs::read_to_string(&tmp_path)
        .map_err(|e| AppError::config(format!("failed reading serialized preset: {e}")));
    drop(std::fs::remove_file(&tmp_path));
    content
}

fn parse_bundle_from_toml(toml_content: &str) -> Result<WorkspacePresetBundle, AppError> {
    let seq = PRESET_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = std::env::temp_dir().join(format!(
        "clustivo-preset-import-{}-{seq}.toml",
        std::process::id()
    ));
    std::fs::write(&tmp_path, toml_content.as_bytes())
        .map_err(|e| AppError::config(format!("failed staging preset TOML: {e}")))?;
    let parsed = read_toml_or_default::<WorkspacePresetBundle>(&tmp_path);
    drop(std::fs::remove_file(&tmp_path));
    parsed
}
