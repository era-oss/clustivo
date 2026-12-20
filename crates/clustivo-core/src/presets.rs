//! Sanitized Workspace Preset Bundle export & import (`F-16.4`).
//!
//! Exports only team-shareable preferences (aliases, custom label columns, sanitized external
//! link templates, PromQL snippets, validated plugins, guardrail policy packs, application
//! projects, and keymaps). Strips ALL kubeconfig paths, secrets, tokens, credentials,
//! embedded URL userinfo/query/fragment tokens, and OS Keychain references.
//!
//! Uses pure in-memory TOML serialization/deserialization (zero temporary files, `SEC-14`)
//! and refuses to overwrite `plugins.toml` on import unless explicitly opted in (`SEC-06`).

use clustivo_platform::{
    KeymapsFile, LocalStore, PluginsFile, PoliciesFile, PromQlFile, StandardPaths,
    load_keymaps_or_default, load_plugins_or_default, load_policies_or_default,
    load_promql_snippets_or_default, save_config_atomic, save_keymaps_atomic, save_plugins_atomic,
    save_policies_atomic, save_promql_snippets_atomic,
};
use clustivo_types::{AppConfig, AppError, ExternalLinkTemplate, WorkspacePresetBundle};
use serde_json::{Map, Number, Value};

use crate::plugins::validate_plugin;
use crate::safety::SafetyGuard;

fn is_sensitive_url_param(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "token"
            | "access_token"
            | "id_token"
            | "refresh_token"
            | "api_key"
            | "apikey"
            | "key"
            | "password"
            | "passwd"
            | "secret"
            | "authorization"
            | "auth"
            | "bearer"
            | "session"
            | "session_token"
    )
}

fn scrub_kv_segment(segment: &str) -> String {
    let safe_params: Vec<&str> = segment
        .split('&')
        .filter(|pair| {
            if let Some((key, _)) = pair.split_once('=') {
                !is_sensitive_url_param(key.trim())
            } else {
                true
            }
        })
        .collect();
    safe_params.join("&")
}

/// Strips embedded userinfo (`user:pass@`) and sensitive query/fragment parameters (`token=`,
/// `access_token=`, `api_key=`, `password=`, `secret=`, `auth=`) from an external observability
/// URL template (`SEC-22`).
#[must_use]
pub fn sanitize_url_template(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip embedded userinfo strictly within the authority (before `/`, `?`, or `#`).
    let without_userinfo = if let Some(scheme_end) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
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

    let (before_frag, frag_opt) = match without_userinfo.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (without_userinfo.as_str(), None),
    };

    let mut out = if let Some((base, query)) = before_frag.split_once('?') {
        let scrubbed_query = scrub_kv_segment(query);
        if scrubbed_query.is_empty() {
            base.to_owned()
        } else {
            format!("{base}?{scrubbed_query}")
        }
    } else {
        before_frag.to_owned()
    };

    if let Some(frag) = frag_opt {
        let scrubbed_frag = scrub_kv_segment(frag);
        if !scrubbed_frag.is_empty() {
            out.push('#');
            out.push_str(&scrubbed_frag);
        }
    }

    out
}

fn contains_secret_token_prefix(haystack: &str, prefix: &str, min_tail_len: usize) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(prefix) {
        let start = offset + rel;
        let boundary_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let tail_start = start + prefix.len();
        let tail_len = bytes[tail_start..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            .count();
        if boundary_ok && tail_len >= min_tail_len {
            return true;
        }
        offset = tail_start;
    }
    false
}

/// Checks whether a serialized TOML workspace preset contains any forbidden secret or credential keys.
#[must_use]
pub fn contains_forbidden_secret_fields(raw_toml: &str) -> bool {
    // Reuse Layer 0.5 fast pre-filter + platform/SafetyGuard secret redactors so benign keys
    // (such as `keymaps = []` or `disk-usage`) never false-positive while real tokens, JWTs,
    // URL userinfo, PEM blocks, and API keys always fail closed (`T3-27`).
    if clustivo_platform::diagnostics::may_contain_secret(raw_toml) {
        if clustivo_platform::diagnostics::scrub_platform_secrets(raw_toml) != raw_toml {
            return true;
        }
        if SafetyGuard::redact_text_secrets(raw_toml) != raw_toml {
            return true;
        }
    }
    let lower = raw_toml.to_ascii_lowercase();
    lower.contains("keychain_secret_ref")
        || lower.contains("keychain_api_key_ref")
        || lower.contains("keychain_passphrase_ref")
        || lower.contains("kubeconfig_paths")
        || lower.contains("authorization:")
        || lower.contains("bearer ")
        || lower.contains("sk_live_")
        || contains_secret_token_prefix(&lower, "sk-", 8)
        || lower.contains("ghp_")
        || lower.contains("github_pat_")
        || contains_secret_token_prefix(&lower, "akia", 12)
        || lower.contains("-----begin ")
        || lower.contains("client-key-data")
        || lower.contains("k8s-aws-v1.")
}

fn scrub_preset_text(raw: &str) -> String {
    let s1 = clustivo_platform::diagnostics::scrub_platform_secrets(raw);
    let mut out = SafetyGuard::redact_text_secrets(&s1);
    for scheme in ["bearer ", "basic ", "authorization: "] {
        loop {
            let lower = out.to_ascii_lowercase();
            let needle = format!("{scheme}[redacted]");
            let Some(pos) = lower.find(&needle) else {
                break;
            };
            out.replace_range(pos..pos + needle.len(), "[REDACTED]");
        }
    }
    out
}

/// Builds and serializes a strictly sanitized [`WorkspacePresetBundle`] into pretty TOML
/// completely in memory (zero temporary files).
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

    let aliases = config
        .aliases
        .iter()
        .map(|(k, v)| (k.clone(), scrub_preset_text(v)))
        .collect();

    let sanitized_links: Vec<ExternalLinkTemplate> = config
        .external_links
        .iter()
        .map(|link| ExternalLinkTemplate {
            id: link.id.clone(),
            name: scrub_preset_text(&link.name),
            kind: link.kind,
            url_template: scrub_preset_text(&sanitize_url_template(&link.url_template)),
        })
        .collect();

    let promql_snippets = load_promql_snippets_or_default(paths)?
        .snippets
        .into_iter()
        .map(|mut s| {
            s.name = scrub_preset_text(&s.name);
            s.description = scrub_preset_text(&s.description);
            s.query = scrub_preset_text(&s.query);
            s
        })
        .collect();
    let plugins = load_plugins_or_default(paths)?
        .plugins
        .into_iter()
        .map(|mut p| {
            p.name = scrub_preset_text(&p.name);
            p.description = scrub_preset_text(&p.description);
            p.command = scrub_preset_text(&p.command);
            p.args = p.args.into_iter().map(|a| scrub_preset_text(&a)).collect();
            p
        })
        .collect();
    let policy_packs = load_policies_or_default(paths)?
        .packs
        .into_iter()
        .map(|mut pack| {
            pack.name = scrub_preset_text(&pack.name);
            for rule in &mut pack.rules {
                rule.name = scrub_preset_text(&rule.name);
                rule.description = scrub_preset_text(&rule.description);
                rule.param = scrub_preset_text(&rule.param);
                rule.remediation = scrub_preset_text(&rule.remediation);
            }
            pack
        })
        .collect();
    let keymaps = load_keymaps_or_default(paths)?.keymaps;

    let mut app_projects = store.list_app_projects()?;
    if app_projects.is_empty() {
        app_projects.clone_from(&config.app_projects);
    }
    for proj in &mut app_projects {
        proj.name = scrub_preset_text(&proj.name);
        proj.description = scrub_preset_text(&proj.description);
    }

    let bundle = WorkspacePresetBundle {
        schema_version: 1,
        name: scrub_preset_text(clean_name),
        exported_at_epoch_ms: now_epoch_ms,
        aliases,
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
/// without overwriting cluster credentials, kubeconfig paths, read-only safety locks, or
/// executable plugin definitions (`allow_import_plugins = false` by default, `SEC-06`).
pub fn import_workspace_preset(
    toml_content: &str,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    persist_files: bool,
) -> Result<(WorkspacePresetBundle, String), AppError> {
    import_workspace_preset_with_options(toml_content, config, paths, store, persist_files, false)
}

/// Validates and merges a sanitized TOML [`WorkspacePresetBundle`] into local workspace state.
///
/// Executable plugin definitions are ONLY written to `plugins.toml` when BOTH `persist_files`
/// AND `allow_import_plugins` are explicitly `true` (`SEC-06`).
pub fn import_workspace_preset_with_options(
    toml_content: &str,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    persist_files: bool,
    allow_import_plugins: bool,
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

    // Pre-load existing user TOML files BEFORE mutating config/store or writing any file so a
    // malformed or unreadable user file aborts preset import cleanly without wiping data (`XPLAT-10`).
    let mut existing_promql = if persist_files && !bundle.promql_snippets.is_empty() {
        Some(load_promql_snippets_or_default(paths)?)
    } else {
        None
    };
    let mut existing_plugins =
        if persist_files && allow_import_plugins && !bundle.plugins.is_empty() {
            Some(load_plugins_or_default(paths)?)
        } else {
            None
        };
    let mut existing_policies = if persist_files && !bundle.policy_packs.is_empty() {
        Some(load_policies_or_default(paths)?)
    } else {
        None
    };
    let mut existing_keymaps = if persist_files && !bundle.keymaps.is_empty() {
        Some(load_keymaps_or_default(paths)?)
    } else {
        None
    };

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

    let mut imported_plugins_count = 0_usize;
    if persist_files {
        save_config_atomic(paths, config)?;
        if let Some(ref mut file) = existing_promql {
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
                    snippets: file.snippets.clone(),
                },
            )?;
        }
        if let Some(ref mut file) = existing_plugins {
            for p in &bundle.plugins {
                if let Some(pos) = file.plugins.iter().position(|x| x.id == p.id) {
                    file.plugins[pos] = p.clone();
                } else {
                    file.plugins.push(p.clone());
                }
            }
            imported_plugins_count = bundle.plugins.len();
            save_plugins_atomic(
                paths,
                &PluginsFile {
                    plugins: file.plugins.clone(),
                },
            )?;
        }
        if let Some(ref mut file) = existing_policies {
            for pack in &bundle.policy_packs {
                if let Some(pos) = file.packs.iter().position(|x| x.id == pack.id) {
                    file.packs[pos] = pack.clone();
                } else {
                    file.packs.push(pack.clone());
                }
            }
            save_policies_atomic(
                paths,
                &PoliciesFile {
                    packs: file.packs.clone(),
                },
            )?;
        }
        if let Some(ref mut file) = existing_keymaps {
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
                    keymaps: file.keymaps.clone(),
                },
            )?;
        }
    }

    let skipped_plugins = bundle.plugins.len().saturating_sub(imported_plugins_count);
    let plugins_note = if skipped_plugins > 0 {
        format!("{imported_plugins_count} plugins ({skipped_plugins} skipped; opt-in required)")
    } else {
        format!("{imported_plugins_count} plugins")
    };
    let summary = format!(
        "Imported preset `{}` ({} aliases, {} links, {} snippets, {plugins_note}, {} policy packs, {} projects)",
        bundle.name,
        bundle.aliases.len(),
        bundle.external_links.len(),
        bundle.promql_snippets.len(),
        bundle.policy_packs.len(),
        bundle.app_projects.len(),
    );
    Ok((bundle, summary))
}

// ---------------------------------------------------------------------------
// Pure in-memory TOML serializer & parser for WorkspacePresetBundle (SEC-14)
// ---------------------------------------------------------------------------

fn serialize_bundle_to_toml(bundle: &WorkspacePresetBundle) -> Result<String, AppError> {
    let val = serde_json::to_value(bundle)
        .map_err(|e| AppError::config(format!("failed serializing workspace preset: {e}")))?;
    let Some(map) = val.as_object() else {
        return Err(AppError::config("workspace preset must serialize as table"));
    };
    let mut out = String::new();
    emit_toml_table(&mut out, &[], map);
    Ok(out)
}

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        key.to_owned()
    } else {
        format_toml_string(key)
    }
}

fn format_toml_path(path: &[String]) -> String {
    path.iter()
        .map(|s| format_toml_key(s))
        .collect::<Vec<_>>()
        .join(".")
}

fn format_toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_array_of_tables(arr: &[Value]) -> bool {
    !arr.is_empty() && arr.iter().all(Value::is_object)
}

fn format_toml_inline_value(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(format_toml_string(s)),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(format_toml_inline_value).collect();
            Some(format!("[{}]", parts.join(", ")))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .filter_map(|(k, v)| {
                    format_toml_inline_value(v).map(|fv| format!("{} = {fv}", format_toml_key(k)))
                })
                .collect();
            Some(format!("{{ {} }}", parts.join(", ")))
        }
    }
}

fn emit_toml_table(out: &mut String, prefix: &[String], map: &Map<String, Value>) {
    // 1. Emit inline key-values first (scalars and non-table arrays)
    for (k, v) in map {
        match v {
            Value::Null | Value::Object(_) => {}
            Value::Array(arr) if is_array_of_tables(arr) => {}
            other => {
                if let Some(rendered) = format_toml_inline_value(other) {
                    out.push_str(&format!("{} = {rendered}\n", format_toml_key(k)));
                }
            }
        }
    }

    // 2. Emit sub-tables `[prefix.k]`
    for (k, v) in map {
        if let Value::Object(sub) = v {
            let mut next_prefix = prefix.to_vec();
            next_prefix.push(k.clone());
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(&format!("[{}]\n", format_toml_path(&next_prefix)));
            emit_toml_table(out, &next_prefix, sub);
        }
    }

    // 3. Emit arrays of tables `[[prefix.k]]`
    for (k, v) in map {
        if let Value::Array(arr) = v
            && is_array_of_tables(arr)
        {
            let mut next_prefix = prefix.to_vec();
            next_prefix.push(k.clone());
            let header = format_toml_path(&next_prefix);
            for item in arr {
                if let Some(sub) = item.as_object() {
                    if !out.is_empty() && !out.ends_with("\n\n") {
                        out.push('\n');
                    }
                    out.push_str(&format!("[[{header}]]\n"));
                    emit_toml_table(out, &next_prefix, sub);
                }
            }
        }
    }
}

fn parse_bundle_from_toml(toml_content: &str) -> Result<WorkspacePresetBundle, AppError> {
    let val = parse_toml_document(toml_content)?;
    serde_json::from_value::<WorkspacePresetBundle>(val)
        .map_err(|e| AppError::config(format!("failed deserializing workspace preset TOML: {e}")))
}

const MAX_TOML_DEPTH: usize = 64;

struct TomlParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> TomlParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.bump();
            }
            if self.peek() == Some('#') {
                while let Some(c) = self.bump() {
                    if c == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, AppError> {
        let mut path = Vec::new();
        loop {
            self.skip_inline_ws();
            let seg = self.parse_key_segment()?;
            path.push(seg);
            self.skip_inline_ws();
            if self.peek() == Some('.') {
                self.bump();
            } else {
                break;
            }
        }
        Ok(path)
    }

    fn parse_key_segment(&mut self) -> Result<String, AppError> {
        match self.peek() {
            Some('"') => self.parse_basic_string(),
            Some('\'') => self.parse_literal_string(),
            Some(_) => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        self.bump();
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(AppError::config(format!(
                        "invalid TOML key at byte {}",
                        self.pos
                    )));
                }
                Ok(self.src[start..self.pos].to_owned())
            }
            None => Err(AppError::config("unexpected EOF while parsing TOML key")),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, AppError> {
        if self.rest().starts_with("\"\"\"") {
            self.pos += 3;
            if self.rest().starts_with("\r\n") {
                self.pos += 2;
            } else if self.rest().starts_with('\n') {
                self.pos += 1;
            }
            let mut out = String::new();
            while !self.rest().is_empty() {
                if self.rest().starts_with("\"\"\"") {
                    self.pos += 3;
                    return Ok(out);
                }
                let Some(ch) = self.bump() else {
                    break;
                };
                if ch == '\\' {
                    self.parse_escape(&mut out, true)?;
                } else {
                    out.push(ch);
                }
            }
            return Err(AppError::config("unterminated multi-line TOML string"));
        }

        if self.bump() != Some('"') {
            return Err(AppError::config("expected `\"`"));
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(out),
                '\\' => self.parse_escape(&mut out, false)?,
                '\n' | '\r' => {
                    return Err(AppError::config("unterminated single-line TOML string"));
                }
                other => out.push(other),
            }
        }
        Err(AppError::config("unterminated TOML string"))
    }

    fn parse_escape(&mut self, out: &mut String, multiline: bool) -> Result<(), AppError> {
        let Some(esc) = self.bump() else {
            return Err(AppError::config("unterminated TOML escape"));
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{08}'),
            'f' => out.push('\u{0c}'),
            'u' => {
                let code = self.parse_hex_digits(4)?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| AppError::config("invalid \\u escape in TOML"))?;
                out.push(ch);
            }
            'U' => {
                let code = self.parse_hex_digits(8)?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| AppError::config("invalid \\U escape in TOML"))?;
                out.push(ch);
            }
            ' ' | '\t' | '\r' | '\n' if multiline => {
                while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                    self.bump();
                }
            }
            other => {
                return Err(AppError::config(format!(
                    "unsupported TOML escape `\\{other}`"
                )));
            }
        }
        Ok(())
    }

    fn parse_hex_digits(&mut self, count: usize) -> Result<u32, AppError> {
        let Some(slice) = self.rest().get(..count) else {
            return Err(AppError::config(
                "truncated or non-ASCII unicode escape in TOML",
            ));
        };
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::config("invalid hex unicode escape in TOML"));
        }
        let val = u32::from_str_radix(slice, 16)
            .map_err(|_| AppError::config("invalid hex unicode escape in TOML"))?;
        self.pos += count;
        Ok(val)
    }

    fn parse_literal_string(&mut self) -> Result<String, AppError> {
        if self.rest().starts_with("'''") {
            self.pos += 3;
            if self.rest().starts_with("\r\n") {
                self.pos += 2;
            } else if self.rest().starts_with('\n') {
                self.pos += 1;
            }
            let Some(end_rel) = self.rest().find("'''") else {
                return Err(AppError::config(
                    "unterminated multi-line literal TOML string",
                ));
            };
            let content = self.rest()[..end_rel].to_owned();
            self.pos += end_rel + 3;
            return Ok(content);
        }

        if self.bump() != Some('\'') {
            return Err(AppError::config("expected `'`"));
        }
        let start = self.pos;
        while let Some(ch) = self.bump() {
            if ch == '\'' {
                return Ok(self.src[start..self.pos - 1].to_owned());
            }
            if ch == '\n' || ch == '\r' {
                return Err(AppError::config("unterminated literal TOML string"));
            }
        }
        Err(AppError::config("unterminated literal TOML string"))
    }

    fn parse_value(&mut self) -> Result<Value, AppError> {
        self.parse_value_depth(0)
    }

    fn parse_value_depth(&mut self, depth: usize) -> Result<Value, AppError> {
        if depth >= MAX_TOML_DEPTH {
            return Err(AppError::config("TOML nesting depth limit exceeded"));
        }
        self.skip_inline_ws();
        match self.peek() {
            Some('"') => Ok(Value::String(self.parse_basic_string()?)),
            Some('\'') => Ok(Value::String(self.parse_literal_string()?)),
            Some('[') => self.parse_array(depth + 1),
            Some('{') => self.parse_inline_table(depth + 1),
            Some(_) => self.parse_bare_value(),
            None => Err(AppError::config("unexpected EOF while parsing TOML value")),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, AppError> {
        if depth >= MAX_TOML_DEPTH {
            return Err(AppError::config("TOML array nesting depth limit exceeded"));
        }
        self.bump(); // `[`
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(']') {
                self.bump();
                return Ok(Value::Array(items));
            }
            items.push(self.parse_value_depth(depth)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    return Ok(Value::Array(items));
                }
                _ => {
                    return Err(AppError::config(format!(
                        "expected `,` or `]` in TOML array at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<Value, AppError> {
        if depth >= MAX_TOML_DEPTH {
            return Err(AppError::config(
                "TOML inline table nesting depth limit exceeded",
            ));
        }
        self.bump(); // `{`
        let mut obj = Map::new();
        loop {
            self.skip_inline_ws();
            if self.peek() == Some('}') {
                self.bump();
                return Ok(Value::Object(obj));
            }
            let path = self.parse_key_path()?;
            self.skip_inline_ws();
            if self.bump() != Some('=') {
                return Err(AppError::config("expected `=` in TOML inline table"));
            }
            let val = self.parse_value_depth(depth)?;
            insert_dotted_key(&mut obj, &path, val)?;
            self.skip_inline_ws();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some('}') => {
                    self.bump();
                    return Ok(Value::Object(obj));
                }
                _ => {
                    return Err(AppError::config("expected `,` or `}` in TOML inline table"));
                }
            }
        }
    }

    fn parse_bare_value(&mut self) -> Result<Value, AppError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ' ' | '\t' | '\r' | '\n' | '#' | ',' | ']' | '}') {
                break;
            }
            self.bump();
        }
        let raw = &self.src[start..self.pos];
        if raw.is_empty() {
            return Err(AppError::config(format!(
                "empty TOML value at byte {}",
                self.pos
            )));
        }
        if raw == "true" {
            return Ok(Value::Bool(true));
        }
        if raw == "false" {
            return Ok(Value::Bool(false));
        }
        let cleaned = raw.replace('_', "");
        if let Some(hex) = cleaned.strip_prefix("0x") {
            let n = i64::from_str_radix(hex, 16)
                .map_err(|_| AppError::config(format!("invalid hex integer `{raw}`")))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Some(oct) = cleaned.strip_prefix("0o") {
            let n = i64::from_str_radix(oct, 8)
                .map_err(|_| AppError::config(format!("invalid octal integer `{raw}`")))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Some(bin) = cleaned.strip_prefix("0b") {
            let n = i64::from_str_radix(bin, 2)
                .map_err(|_| AppError::config(format!("invalid binary integer `{raw}`")))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Ok(i) = cleaned.parse::<i64>() {
            return Ok(Value::Number(Number::from(i)));
        }
        if let Ok(u) = cleaned.parse::<u64>() {
            return Ok(Value::Number(Number::from(u)));
        }
        if let Ok(f) = cleaned.parse::<f64>()
            && let Some(num) = Number::from_f64(f)
        {
            return Ok(Value::Number(num));
        }
        Err(AppError::config(format!("invalid TOML bare value `{raw}`")))
    }
}

pub(crate) fn parse_toml_document(src: &str) -> Result<Value, AppError> {
    let mut parser = TomlParser::new(src);
    let mut root = Map::new();
    let mut active_table: Vec<String> = Vec::new();

    loop {
        parser.skip_ws_and_comments();
        let Some(ch) = parser.peek() else {
            break;
        };

        if ch == '[' {
            if parser.rest().starts_with("[[") {
                parser.pos += 2;
                let path = parser.parse_key_path()?;
                parser.skip_inline_ws();
                if !parser.rest().starts_with("]]") {
                    return Err(AppError::config(
                        "expected `]]` closing TOML array-of-tables",
                    ));
                }
                parser.pos += 2;
                ensure_array_table_element(&mut root, &path)?;
                active_table = path;
            } else {
                parser.bump();
                let path = parser.parse_key_path()?;
                parser.skip_inline_ws();
                if parser.bump() != Some(']') {
                    return Err(AppError::config("expected `]` closing TOML table header"));
                }
                ensure_table_path(&mut root, &path)?;
                active_table = path;
            }
            parser.skip_inline_ws();
            if parser.peek() == Some('#') {
                while let Some(c) = parser.bump() {
                    if c == '\n' {
                        break;
                    }
                }
            } else if matches!(parser.peek(), Some('\r' | '\n') | None) {
                if parser.peek() == Some('\r') {
                    parser.bump();
                }
                if parser.peek() == Some('\n') {
                    parser.bump();
                }
            } else {
                return Err(AppError::config(
                    "unexpected trailing tokens after TOML header",
                ));
            }
        } else {
            let key_path = parser.parse_key_path()?;
            parser.skip_inline_ws();
            if parser.bump() != Some('=') {
                return Err(AppError::config(format!(
                    "expected `=` in TOML assignment at byte {}",
                    parser.pos
                )));
            }
            let val = parser.parse_value()?;
            let target = resolve_active_table_mut(&mut root, &active_table)?;
            insert_dotted_key(target, &key_path, val)?;

            parser.skip_inline_ws();
            if parser.peek() == Some('#') {
                while let Some(c) = parser.bump() {
                    if c == '\n' {
                        break;
                    }
                }
            } else if matches!(parser.peek(), Some('\r' | '\n') | None) {
                if parser.peek() == Some('\r') {
                    parser.bump();
                }
                if parser.peek() == Some('\n') {
                    parser.bump();
                }
            } else {
                return Err(AppError::config(
                    "unexpected trailing tokens after TOML assignment",
                ));
            }
        }
    }

    Ok(Value::Object(root))
}

fn ensure_table_path<'a>(
    root: &'a mut Map<String, Value>,
    path: &[String],
) -> Result<&'a mut Map<String, Value>, AppError> {
    let mut current = root;
    for seg in path {
        let entry = current
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        current = match entry {
            Value::Object(map) => map,
            Value::Array(arr) => arr
                .last_mut()
                .and_then(Value::as_object_mut)
                .ok_or_else(|| AppError::config(format!("TOML path conflict at `{seg}`")))?,
            _ => {
                return Err(AppError::config(format!("TOML key `{seg}` is not a table")));
            }
        };
    }
    Ok(current)
}

fn ensure_array_table_element(
    root: &mut Map<String, Value>,
    path: &[String],
) -> Result<(), AppError> {
    let Some((last, parents)) = path.split_last() else {
        return Err(AppError::config("empty TOML array-of-tables path"));
    };
    let parent = ensure_table_path(root, parents)?;
    let entry = parent
        .entry(last.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Value::Array(arr) = entry else {
        return Err(AppError::config(format!(
            "TOML key `{last}` is not an array of tables"
        )));
    };
    arr.push(Value::Object(Map::new()));
    Ok(())
}

fn resolve_active_table_mut<'a>(
    root: &'a mut Map<String, Value>,
    path: &[String],
) -> Result<&'a mut Map<String, Value>, AppError> {
    if path.is_empty() {
        return Ok(root);
    }
    ensure_table_path(root, path)
}

fn insert_dotted_key(
    table: &mut Map<String, Value>,
    path: &[String],
    val: Value,
) -> Result<(), AppError> {
    let Some((last, parents)) = path.split_last() else {
        return Err(AppError::config("empty TOML key path"));
    };
    let target = ensure_table_path(table, parents)?;
    target.insert(last.clone(), val);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_toml_document;

    #[test]
    fn toml_parser_rejects_non_ascii_unicode_escapes_without_panicking() {
        // DOM-06: multi-byte UTF-8 inside \u / \U must return Err, never panic.
        assert!(parse_toml_document("key = \"\\u00é\"").is_err());
        assert!(parse_toml_document("key = \"\\u中文\"").is_err());
        assert!(parse_toml_document("key = \"\\U000000é\"").is_err());
        // Valid \u escape still works.
        let parsed = parse_toml_document("key = \"\\u0041\"").unwrap();
        assert_eq!(parsed["key"].as_str(), Some("A"));
    }

    #[test]
    fn toml_parser_rejects_excessive_nesting_depth_without_stack_overflow() {
        // DOM-06: deeply nested arrays and inline tables must fail cleanly.
        let deep_array = format!("a = {}{}", "[".repeat(5000), "]".repeat(5000));
        assert!(parse_toml_document(&deep_array).is_err());

        let deep_table = format!("t = {}{}", "{ a = ".repeat(500), "}".repeat(500));
        assert!(parse_toml_document(&deep_table).is_err());
    }

    #[test]
    fn import_workspace_preset_aborts_without_wiping_malformed_promql_toml() {
        // XPLAT-10: A syntax error in an existing user `promql.toml` must fail preset import
        // safely and leave the user's file completely untouched on disk.
        let tmp = tempfile::tempdir().unwrap();
        let paths = super::StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let store = super::LocalStore::open(&paths).unwrap();

        let malformed_content =
            "[[snippets]]\nid = \"precious-user-query\"\nquery = [unterminated\n";
        std::fs::write(paths.promql_toml_path(), malformed_content).unwrap();

        let preset_toml = r#"
schema_version = 1
name = "team-preset"
exported_at_epoch_ms = 1700000000000
sanitized = true

[[promql_snippets]]
id = "team-cpu"
name = "Team CPU"
description = "Cluster CPU usage"
query = "sum(rate(container_cpu_usage_seconds_total[5m]))"
category = "compute"
builtin = false
"#;
        let mut config = super::AppConfig::default();
        let err = super::import_workspace_preset(preset_toml, &mut config, &paths, &store, true)
            .expect_err("malformed promql.toml must abort preset import");
        assert!(
            !err.message.is_empty(),
            "expected descriptive parse error when promql.toml is malformed"
        );

        // User's original malformed promql.toml must remain completely intact!
        let preserved = std::fs::read_to_string(paths.promql_toml_path()).unwrap();
        assert_eq!(preserved, malformed_content);

        // Export must also propagate the parse error rather than silently dropping user snippets.
        assert!(
            super::export_workspace_preset("backup", &config, &paths, &store, 1_700_000_000_000)
                .is_err()
        );
    }

    #[test]
    fn t3_27_contains_forbidden_secret_fields_and_export_scrubs_promql_and_plugin_command() {
        assert!(super::contains_forbidden_secret_fields(
            "tok = \"github_pat_11ABCDEF1234567890\""
        ));
        assert!(super::contains_forbidden_secret_fields(
            "key = \"sk-proj-secret1234567890\""
        ));
        assert!(super::contains_forbidden_secret_fields(
            "pem = \"-----BEGIN PRIVATE KEY-----\""
        ));
        assert!(super::contains_forbidden_secret_fields(
            "eks = \"k8s-aws-v1.aHR0cHM6Ly9zdHM\""
        ));
        assert!(super::contains_forbidden_secret_fields(
            "jwt = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue12345\""
        ));
        assert!(!super::contains_forbidden_secret_fields(
            "name = \"platform-team\"\nschema_version = 1\n"
        ));

        let tmp = tempfile::tempdir().unwrap();
        let paths = super::StandardPaths::for_home(tmp.path().to_path_buf());
        let store = super::LocalStore::open(&paths).unwrap();
        super::save_promql_snippets_atomic(
            &paths,
            &super::PromQlFile {
                snippets: vec![clustivo_types::SavedPromQlSnippet {
                    id: "q1".to_owned(),
                    name: "Token query".to_owned(),
                    description: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig12345"
                        .to_owned(),
                    query: "up{job=\"api\"}".to_owned(),
                    category: "compute".to_owned(),
                    unit: clustivo_types::MetricUnit::Percent,
                }],
            },
        )
        .unwrap();
        super::save_plugins_atomic(
            &paths,
            &super::PluginsFile {
                plugins: vec![clustivo_types::PluginActionDef {
                    id: "p1".to_owned(),
                    name: "Safe".to_owned(),
                    description: "uses github_pat_11223344556677889900".to_owned(),
                    shortcut: None,
                    scope: clustivo_types::PluginScope::Resource,
                    kinds: Vec::new(),
                    command: "kubectl".to_owned(),
                    args: vec!["get".to_owned(), "pods".to_owned()],
                    confirm: false,
                    background: false,
                    read_only_safe: true,
                }],
            },
        )
        .unwrap();

        let (bundle, toml_str) = super::export_workspace_preset(
            "team-clean",
            &super::AppConfig::default(),
            &paths,
            &store,
            1_700_000_000_000,
        )
        .unwrap();
        assert!(!toml_str.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!toml_str.contains("github_pat_"));
        assert!(bundle.promql_snippets[0].description.contains("[REDACTED]"));
    }
}
