//! Modular Round 1 GUI state models and pure UI helpers re-exported by [`crate::state`].
//!
//! Compiles identically with and without the `rune-ui` feature.

use std::collections::BTreeSet;

use clustivo_types::{
    ClusterId, ContainerFileContent, ContainerFileEntry, DrainOptions, DrainReport,
    ExternalLinkTemplate, JsonPathQueryResult, ObjectKey, ResourceKindRef, ResourceRecord,
    SweepAllResult,
};

use crate::state::ActiveView;

/// RBAC capability checked against [`clustivo_types::RbacEffectiveSummary`] (`F-13.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RbacPerm {
    ExecPods,
    PortForward,
    ReadSecrets,
    MutateWorkloads,
}

/// Multi-tab workspace entry rendered in the shell `TabStrip` (`F-02.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceTab {
    pub id: String,
    pub title: String,
    pub view: ActiveView,
    pub kind: ResourceKindRef,
    pub cluster_id: Option<ClusterId>,
}

/// Single editable key row inside the in-place Secret Editor (`F-05.3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretEditRow {
    pub key: String,
    pub value: String,
    pub base64_mode: bool,
    pub deleted: bool,
    pub original_value: String,
}

/// Opt-in container file browser state inside Inspector (`F-05.7`).
#[derive(Clone, Debug, Default)]
pub struct ContainerFileBrowserState {
    pub container: String,
    pub path: String,
    pub entries: Vec<ContainerFileEntry>,
    pub preview: Option<ContainerFileContent>,
    pub loading: bool,
}

/// Exhaustive `:all` cross-kind sweep state (`F-03.6`).
#[derive(Clone, Debug, Default)]
pub struct SweepAllState {
    pub active: bool,
    pub exclude_kinds: Vec<String>,
    pub since_seconds: Option<i64>,
    pub result: Option<SweepAllResult>,
}

/// Ad-hoc RFC 9535 JSONPath query bar state (`F-03.7`).
#[derive(Clone, Debug, Default)]
pub struct JsonPathBarState {
    pub open: bool,
    pub expression: String,
    pub result: Option<JsonPathQueryResult>,
    pub error: Option<String>,
}

/// Node Drain dialog configuration & PDB risk preview state (`F-04.6`, `F-14.3`).
#[derive(Clone, Debug)]
pub struct DrainDialogState {
    pub open: bool,
    pub ignore_daemonsets: bool,
    pub delete_emptydir_data: bool,
    pub grace_period_seconds: Option<i64>,
    pub preview_report: Option<DrainReport>,
}

impl Default for DrainDialogState {
    fn default() -> Self {
        Self {
            open: false,
            ignore_daemonsets: true,
            delete_emptydir_data: false,
            grace_period_seconds: Some(30),
            preview_report: None,
        }
    }
}

impl DrainDialogState {
    #[must_use]
    pub fn to_options(&self, dry_run: bool) -> DrainOptions {
        DrainOptions {
            grace_period_seconds: self.grace_period_seconds,
            ignore_daemonsets: self.ignore_daemonsets,
            delete_emptydir_data: self.delete_emptydir_data,
            cordon_first: true,
            dry_run,
        }
    }
}

/// Parsed SSO / device-code hint extracted from a `SignInNeeded(detail)` stderr banner (`F-01.8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInHint {
    pub detail: String,
    pub url: Option<String>,
    pub device_code: Option<String>,
}

/// Extracts any `https://` sign-in URL and device code (e.g. `ABCD-1234` or `WXYZ-9876`)
/// from an exec-plugin `SignInNeeded` stderr string (`F-01.8`).
#[must_use]
pub fn parse_sign_in_hint(detail: &str) -> SignInHint {
    let url = detail.split_whitespace().find_map(|tok| {
        let clean =
            tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | '.' | ';'));
        if clean.starts_with("https://") || clean.starts_with("http://") {
            Some(clean.to_owned())
        } else {
            None
        }
    });

    // Look for standard OIDC/AWS SSO device codes like `ABCD-EFGH` or `1234-5678`
    let device_code = detail.split_whitespace().find_map(|tok| {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if let Some((left, right)) = clean.split_once('-')
            && (3..=5).contains(&left.len())
            && (3..=5).contains(&right.len())
            && left
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && right
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && (left.chars().any(|c| c.is_ascii_uppercase())
                || right.chars().any(|c| c.is_ascii_uppercase()))
        {
            Some(clean.to_owned())
        } else {
            None
        }
    });

    SignInHint {
        detail: detail.to_owned(),
        url,
        device_code,
    }
}

/// Extracts container names from a Pod's `raw_json` or `summary_json` (`spec.containers` +
/// `spec.initContainers` + `status.containerStatuses`) so Pod Exec never hardcodes `"app"`.
#[must_use]
pub fn extract_pod_containers(
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_name = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            names.push(trimmed.to_owned());
        }
    };

    for source in [raw_json, record.and_then(|r| r.summary_json.as_ref())]
        .into_iter()
        .flatten()
    {
        for field in ["containers", "initContainers", "ephemeralContainers"] {
            if let Some(arr) = source
                .get("spec")
                .and_then(|s| s.get(field))
                .and_then(|v| v.as_array())
            {
                for c in arr {
                    if let Some(name) = c.get("name").and_then(|n| n.as_str()) {
                        push_name(name);
                    }
                }
            }
        }
        for field in ["containerStatuses", "initContainerStatuses"] {
            if let Some(arr) = source
                .get("status")
                .and_then(|s| s.get(field))
                .and_then(|v| v.as_array())
            {
                for c in arr {
                    if let Some(name) = c.get("name").and_then(|n| n.as_str()) {
                        push_name(name);
                    }
                }
            }
        }
    }

    if let Some(rec) = record
        && let Some(csv) = rec
            .extra_columns
            .get("containers")
            .or_else(|| rec.extra_columns.get("container"))
    {
        for part in csv.split(',') {
            push_name(part);
        }
    }

    names
}

/// Expands an [`ExternalLinkTemplate`] for a specific Kubernetes resource (`F-07.4`).
#[must_use]
pub fn expand_external_link_template(tpl: &ExternalLinkTemplate, key: &ObjectKey) -> String {
    let ns = key.namespace.as_deref().unwrap_or("default");
    tpl.url_template
        .replace("{cluster}", &key.cluster_id.0)
        .replace("{namespace}", ns)
        .replace("{pod}", &key.name)
        .replace("{workload}", &key.name)
        .replace("{from}", "now-1h")
        .replace("{to}", "now")
}

/// Splits a Property Filter DSL query into removable display tokens (`F-03.2`).
#[must_use]
pub fn tokenize_filter_chips(query: &str) -> Vec<String> {
    let mut chips = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let tokens: Vec<&str> = query.split_whitespace().collect();
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = tokens[i];
        if tok.eq_ignore_ascii_case("AND") || tok.eq_ignore_ascii_case("OR") {
            if !cur.is_empty() {
                chips.push(std::mem::take(&mut cur));
            }
            i += 1;
            continue;
        }
        // Group `col op value` triplets (e.g. `status = Running`) into a single chip
        if cur.is_empty()
            && !in_quotes
            && i + 2 < tokens.len()
            && matches!(
                tokens[i + 1],
                "=" | "!=" | ":" | "!:" | ">" | ">=" | "<" | "<=" | "~"
            )
        {
            chips.push(format!("{} {} {}", tok, tokens[i + 1], tokens[i + 2]));
            i += 3;
            continue;
        }

        if tok.contains('"') {
            in_quotes = !in_quotes;
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(tok);
        if !in_quotes {
            chips.push(std::mem::take(&mut cur));
        }
        i += 1;
    }
    if !cur.is_empty() {
        chips.push(cur);
    }
    chips
}

/// Removes the chip at `index` from a Property Filter DSL query string.
#[must_use]
pub fn remove_filter_chip(query: &str, remove_idx: usize) -> String {
    let mut chips = tokenize_filter_chips(query);
    if remove_idx < chips.len() {
        chips.remove(remove_idx);
    }
    chips.join(" ")
}

/// Derives the top-level domain bucket for a CRD `apiGroup` (`F-05.5`), e.g.
/// `apps.cert-manager.io` -> `cert-manager.io`, `argoproj.io` -> `argoproj.io`.
#[must_use]
pub fn crd_domain_for_group(group: &str) -> String {
    let trimmed = group.trim();
    if trimmed.is_empty() {
        return "core".to_owned();
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        trimmed.to_owned()
    }
}

/// Collects deterministic dynamic CRD `additionalPrinterColumns` keys across visible rows (`F-05.5`).
/// Excludes internal helper keys like `"message"` or `"reason"` on Events.
#[must_use]
pub fn collect_dynamic_extra_columns(records: &[&ResourceRecord], max_cols: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for rec in records {
        for key in rec.extra_columns.keys() {
            if !key.is_empty()
                && !matches!(
                    key.as_str(),
                    "message" | "reason" | "containers" | "container"
                )
            {
                seen.insert(key.clone());
            }
        }
    }
    seen.into_iter().take(max_cols).collect()
}

/// Strips distro build suffixes (e.g. `v1.31.4-eks-a1b2c3` -> `v1.31.4`) for clean header badges (`F-02.1`).
#[must_use]
pub fn strip_distro_version(raw: &str) -> String {
    let trimmed = raw.trim();
    let cut = trimmed.find(['-', '+']).unwrap_or(trimmed.len());
    trimmed[..cut].to_owned()
}
