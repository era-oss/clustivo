//! Parameterized k9s `:command` parser, syntax hints, palette prefix parser, and MRU / command
//! history ring buffers (`U-10`).
//!
//! Compiles cleanly under both default (`rune-ui`) and `--no-default-features` builds.

use std::collections::VecDeque;

use clustivo_types::ObjectKey;

/// Maximum number of `:command` entries retained in the ring buffer.
pub const MAX_COMMAND_HISTORY: usize = 50;
/// Maximum number of palette item IDs tracked for MRU ranking.
pub const MAX_MRU_PALETTE_IDS: usize = 50;
/// Maximum number of recently inspected resources surfaced in the unified palette.
pub const MAX_RECENT_INSPECTED: usize = 10;

/// Parsed namespace selector argument from a `:command`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceArg {
    All,
    Previous,
    Named(String),
}

/// Parsed filter & namespace arguments for resource table commands (`:po`, `:deploy`, `:no`, …).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceFilterArgs {
    pub namespace: Option<NamespaceArg>,
    pub filter_tokens: Vec<String>,
}

impl ResourceFilterArgs {
    /// Joins normalized filter tokens into a `ColumnFilterExpr`-compatible query string.
    #[must_use]
    pub fn joined_filter_query(&self) -> Option<String> {
        if self.filter_tokens.is_empty() {
            None
        } else {
            Some(self.filter_tokens.join(" "))
        }
    }
}

/// Structured representation of a parameterized k9s `:command`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedK9sCommand {
    /// Resource table navigation with optional namespace scope and filter query.
    ResourceView {
        canonical_cmd: String,
        args: ResourceFilterArgs,
    },
    /// Stream pod or workload logs: `:logs [ns/]target [container] [-p|--previous]`.
    Logs {
        target: String,
        namespace: Option<String>,
        container: Option<String>,
        previous: bool,
    },
    /// Attach exec shell to a pod: `:exec [ns/]pod [container]`.
    Exec {
        target: String,
        namespace: Option<String>,
        container: Option<String>,
    },
    /// Open port-forward dock or start a specific tunnel: `:pf [[ns/]target <remote>[:<local>]]`.
    PortForward {
        target: Option<String>,
        namespace: Option<String>,
        remote_port: Option<u16>,
        local_port: u16,
    },
    /// Scale a Deployment/StatefulSet/ReplicaSet via `SafetyGuard`: `:scale [ns/]name <replicas>`.
    Scale {
        target: String,
        namespace: Option<String>,
        replicas: i32,
    },
    /// Diff two cached resources: `:diff [ns1/]name1 [ns2/]name2`.
    Diff { left: String, right: String },
    /// Run a PromQL expression directly: `:prom <expr>`.
    PromQl { expr: String },
    /// Cross-cluster global search: `:find [query]`.
    Find { query: Option<String> },
    /// Namespace switcher or namespaces table: `:ns [ns|-|all|*|-A]`.
    Namespace { arg: Option<NamespaceArg> },
    /// Cluster context switcher: `:ctx [cluster|-]`.
    Context { arg: Option<String> },
    /// Standard view/action command handled by the existing dispatcher.
    Simple { cmd: String, rest: String },
}

/// Category filter prefix for the unified Command Palette (`Cmd/Ctrl+K`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PaletteFilterScope {
    #[default]
    All,
    /// `>` — Actions & k9s commands only.
    Actions,
    /// `@` — Clusters & saved cluster workspaces only.
    ClustersAndWorkspaces,
    /// `#` — Namespaces only.
    Namespaces,
    /// `!` — User plugins (`plugins.toml`) only.
    Plugins,
}

/// Parses an optional leading scope prefix (`>`, `@`, `#`, `!`) from a Command Palette query.
#[must_use]
pub fn parse_palette_prefix(raw: &str) -> (PaletteFilterScope, String) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('>') {
        (
            PaletteFilterScope::Actions,
            rest.trim().to_ascii_lowercase(),
        )
    } else if let Some(rest) = trimmed.strip_prefix('@') {
        (
            PaletteFilterScope::ClustersAndWorkspaces,
            rest.trim().to_ascii_lowercase(),
        )
    } else if let Some(rest) = trimmed.strip_prefix('#') {
        (
            PaletteFilterScope::Namespaces,
            rest.trim().to_ascii_lowercase(),
        )
    } else if let Some(rest) = trimmed.strip_prefix('!') {
        (
            PaletteFilterScope::Plugins,
            rest.trim().to_ascii_lowercase(),
        )
    } else {
        (
            PaletteFilterScope::All,
            trimmed.trim_start_matches(':').trim().to_ascii_lowercase(),
        )
    }
}

/// Returns whether a command name maps to a resource table view, and whether that resource is
/// cluster-scoped (`true` for `nodes`, `false` for namespaced resources).
#[must_use]
fn resource_table_command_info(cmd: &str) -> Option<(&'static str, bool)> {
    match cmd {
        "po" | "pod" | "pods" => Some(("po", false)),
        "dp" | "deploy" | "deployment" | "deployments" => Some(("deploy", false)),
        "sts" | "statefulset" | "statefulsets" => Some(("sts", false)),
        "ds" | "daemonset" | "daemonsets" => Some(("ds", false)),
        "svc" | "service" | "services" => Some(("svc", false)),
        "ing" | "ingress" | "ingresses" => Some(("ing", false)),
        "cm" | "configmap" | "configmaps" => Some(("cm", false)),
        "sec" | "secret" | "secrets" => Some(("sec", false)),
        "no" | "node" | "nodes" => Some(("no", true)),
        "ev" | "event" | "events" => Some(("ev", false)),
        _ => None,
    }
}

/// Tokenizes a command line respecting single and double quotes.
#[must_use]
pub fn tokenize_command_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Normalizes a k9s-style regex filter token (`/api` -> `/api/`, `!/sys` -> `!/sys/`).
#[must_use]
fn normalize_regex_token(tok: &str) -> Option<String> {
    let (neg, body) = if let Some(rest) = tok.strip_prefix("!/") {
        (true, rest)
    } else {
        (false, tok.strip_prefix('/')?)
    };
    let inner = body.strip_suffix('/').unwrap_or(body);
    if inner.is_empty() {
        return None;
    }
    if neg {
        Some(format!("!/{inner}/"))
    } else {
        Some(format!("/{inner}/"))
    }
}

/// Splits an optional `namespace/name` (or `kind/name` for pf) spec.
/// For `svc/api` or `pod/api`, callers that accept a kind prefix strip it separately.
#[must_use]
pub fn split_ns_name(raw: &str) -> (Option<String>, String) {
    if let Some((ns, name)) = raw.split_once('/')
        && !ns.is_empty()
        && !name.is_empty()
    {
        return (Some(ns.to_owned()), name.to_owned());
    }
    (None, raw.to_owned())
}

/// Formats a label selector token safely for `ColumnFilterExpr` (`-l app=web` or `-l 'a in (x,y)'`).
fn format_label_selector_token(selector: &str) -> String {
    if selector.chars().any(char::is_whitespace) {
        format!("-l '{selector}'")
    } else {
        format!("-l {selector}")
    }
}

fn looks_like_filter_expression(tok: &str) -> bool {
    tok.starts_with('/')
        || tok.starts_with("!/")
        || tok.starts_with('!')
        || tok.contains('=')
        || tok.contains(':')
        || tok.contains('>')
        || tok.contains('<')
        || tok.contains('~')
}

/// Parses resource view arguments (`:po <ns|-A|/regex|-l k=v>`).
fn parse_resource_filter_args(tokens: &[String], cluster_scoped: bool) -> ResourceFilterArgs {
    let mut out = ResourceFilterArgs::default();
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "-A" || tok == "--all-namespaces" || tok == "*" {
            if !cluster_scoped {
                out.namespace = Some(NamespaceArg::All);
            }
            i += 1;
            continue;
        }
        if tok == "-n" || tok == "--namespace" {
            if let Some(ns) = tokens.get(i + 1) {
                if !cluster_scoped {
                    out.namespace = Some(parse_ns_token(ns));
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if tok == "-l" || tok == "--selector" {
            if let Some(sel) = tokens.get(i + 1) {
                out.filter_tokens.push(format_label_selector_token(sel));
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(sel) = tok.strip_prefix("-l")
            && !sel.is_empty()
        {
            out.filter_tokens.push(format_label_selector_token(sel));
            i += 1;
            continue;
        }
        if let Some(re) = normalize_regex_token(tok) {
            out.filter_tokens.push(re);
            i += 1;
            continue;
        }
        // First bare identifier on a namespaced resource acts as namespace scope (k9s convention:
        // `:po kube-system` or `:po -` or `:po all`); subsequent tokens or cluster-scoped bare
        // tokens (e.g. `:no worker-1`) become filter expressions.
        if !cluster_scoped
            && out.namespace.is_none()
            && out.filter_tokens.is_empty()
            && !looks_like_filter_expression(tok)
        {
            out.namespace = Some(parse_ns_token(tok));
        } else {
            out.filter_tokens.push(tok.clone());
        }
        i += 1;
    }
    out
}

fn parse_ns_token(tok: &str) -> NamespaceArg {
    if tok == "-" {
        NamespaceArg::Previous
    } else if tok == "-A"
        || tok == "--all-namespaces"
        || tok == "*"
        || tok.eq_ignore_ascii_case("all")
    {
        NamespaceArg::All
    } else {
        NamespaceArg::Named(tok.to_owned())
    }
}

/// Parses a `:pf` port argument (`8080` or `8080:18080` -> `(remote_port, local_port)`).
fn parse_pf_ports(raw: &str) -> Result<(u16, u16), String> {
    if let Some((a, b)) = raw.split_once(':') {
        let remote: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("Invalid remote port `{a}` in `{raw}` (expected 1..=65535)"))?;
        if remote == 0 {
            return Err("Remote port must be >= 1".to_owned());
        }
        let local: u16 = if b.trim().is_empty() {
            0
        } else {
            b.trim()
                .parse()
                .map_err(|_| format!("Invalid local port `{b}` in `{raw}` (expected 0..=65535)"))?
        };
        Ok((remote, local))
    } else {
        let remote: u16 = raw
            .trim()
            .parse()
            .map_err(|_| format!("Invalid port `{raw}` (expected `<remote>[:<local>]`)"))?;
        if remote == 0 {
            return Err("Remote port must be >= 1".to_owned());
        }
        Ok((remote, 0))
    }
}

/// Parses a k9s `:command` string (with or without leading `:`), applying `alias_resolver`
/// to the head command word first.
pub fn parse_k9s_command(
    raw: &str,
    alias_resolver: impl Fn(&str) -> Option<String>,
) -> Result<Option<ParsedK9sCommand>, String> {
    let trimmed = raw.trim().trim_start_matches(':').trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let tokens = tokenize_command_args(trimmed);
    let Some(first) = tokens.first() else {
        return Ok(None);
    };
    let raw_cmd = first.to_ascii_lowercase();
    let resolved = alias_resolver(&raw_cmd)
        .map(|s| s.trim().trim_start_matches(':').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_cmd);

    let rest_raw = trimmed
        .split_once(char::is_whitespace)
        .map_or("", |(_, r)| r.trim());
    let arg_tokens = &tokens[1..];

    if let Some((canonical, cluster_scoped)) = resource_table_command_info(&resolved) {
        let args = parse_resource_filter_args(arg_tokens, cluster_scoped);
        return Ok(Some(ParsedK9sCommand::ResourceView {
            canonical_cmd: canonical.to_owned(),
            args,
        }));
    }

    match resolved.as_str() {
        "ns" | "namespace" | "namespaces" => {
            let arg = arg_tokens.first().map(|s| parse_ns_token(s));
            Ok(Some(ParsedK9sCommand::Namespace { arg }))
        }
        "ctx" | "context" => {
            let arg = arg_tokens.first().cloned();
            Ok(Some(ParsedK9sCommand::Context { arg }))
        }
        "find" => {
            let query = (!rest_raw.is_empty()).then(|| rest_raw.to_owned());
            Ok(Some(ParsedK9sCommand::Find { query }))
        }
        "logs" | "log" => {
            let mut previous = false;
            let mut positional = Vec::new();
            for tok in arg_tokens {
                if tok == "-p" || tok == "--previous" {
                    previous = true;
                } else {
                    positional.push(tok.as_str());
                }
            }
            let Some(raw_target) = positional.first() else {
                return Err(
                    "Usage: :logs [namespace/]<pod-or-deploy> [container] [-p|--previous]"
                        .to_owned(),
                );
            };
            let (namespace, target) = split_ns_name(raw_target);
            let container = positional.get(1).map(|s| (*s).to_owned());
            Ok(Some(ParsedK9sCommand::Logs {
                target,
                namespace,
                container,
                previous,
            }))
        }
        "exec" | "sh" | "shell" => {
            let Some(raw_target) = arg_tokens.first() else {
                return Err("Usage: :exec [namespace/]<pod> [container]".to_owned());
            };
            let (namespace, target) = split_ns_name(raw_target);
            let container = arg_tokens.get(1).cloned();
            Ok(Some(ParsedK9sCommand::Exec {
                target,
                namespace,
                container,
            }))
        }
        "pf" | "port-forwards" | "portforward" => {
            if arg_tokens.is_empty() {
                return Ok(Some(ParsedK9sCommand::PortForward {
                    target: None,
                    namespace: None,
                    remote_port: None,
                    local_port: 0,
                }));
            }
            if arg_tokens.len() < 2 {
                return Err(
                    "Usage: :pf (open dock) or :pf [namespace/]<svc-or-pod> <remote>[:<local>]"
                        .to_owned(),
                );
            }
            let (namespace, target) = split_ns_name(&arg_tokens[0]);
            let (remote_port, local_port) = parse_pf_ports(&arg_tokens[1])?;
            Ok(Some(ParsedK9sCommand::PortForward {
                target: Some(target),
                namespace,
                remote_port: Some(remote_port),
                local_port,
            }))
        }
        "scale" => {
            if arg_tokens.len() < 2 {
                return Err("Usage: :scale [namespace/]<deployment-or-sts> <replicas>".to_owned());
            }
            let (namespace, target) = split_ns_name(&arg_tokens[0]);
            let replicas: i32 = arg_tokens[1].parse().map_err(|_| {
                format!(
                    "Invalid replica count `{}` (expected integer >= 0)",
                    arg_tokens[1]
                )
            })?;
            if replicas < 0 {
                return Err("Replica count cannot be negative".to_owned());
            }
            Ok(Some(ParsedK9sCommand::Scale {
                target,
                namespace,
                replicas,
            }))
        }
        "diff" => {
            if arg_tokens.len() < 2 {
                return Err("Usage: :diff [ns1/]<name1> [ns2/]<name2>".to_owned());
            }
            Ok(Some(ParsedK9sCommand::Diff {
                left: arg_tokens[0].clone(),
                right: arg_tokens[1].clone(),
            }))
        }
        "prom" => {
            if rest_raw.is_empty() {
                return Ok(Some(ParsedK9sCommand::Simple {
                    cmd: "promql".to_owned(),
                    rest: String::new(),
                }));
            }
            Ok(Some(ParsedK9sCommand::PromQl {
                expr: rest_raw.to_owned(),
            }))
        }
        _ => Ok(Some(ParsedK9sCommand::Simple {
            cmd: resolved,
            rest: rest_raw.to_owned(),
        })),
    }
}

/// Returns a contextual syntax hint for the current palette / `:command` input.
#[must_use]
pub fn syntax_hint_for_input(raw: &str, is_k9s_mode: bool) -> Option<&'static str> {
    let trimmed = raw.trim();
    if !is_k9s_mode && !trimmed.starts_with(':') {
        if trimmed.is_empty() {
            return Some(
                "Prefixes: `>` actions · `@` clusters & workspaces · `#` namespaces · `!` plugins · `:` k9s commands",
            );
        }
        if trimmed.starts_with('>') {
            return Some("Filter: Actions & k9s commands");
        }
        if trimmed.starts_with('@') {
            return Some("Filter: Clusters & Saved Workspaces");
        }
        if trimmed.starts_with('#') {
            return Some("Filter: Active Cluster Namespaces");
        }
        if trimmed.starts_with('!') {
            return Some("Filter: Declarative User Plugins (plugins.toml)");
        }
        return None;
    }

    let body = trimmed.trim_start_matches(':').trim();
    if body.is_empty() {
        return Some(
            "Syntax: :po [ns|-A|/regex|-l k=v] · :logs <pod> [ctr] · :pf <svc> <port>[:<local>] · :scale <deploy> <n> · ↑/↓ history",
        );
    }
    let head = body
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match head.as_str() {
        "po" | "pod" | "pods" => Some("Syntax: :po [namespace | -A | -] [/regex] [-l key=val]"),
        "dp" | "deploy" | "deployment" | "deployments" => {
            Some("Syntax: :deploy [namespace | -A] [/regex] [-l key=val]")
        }
        "sts" | "statefulset" | "statefulsets" => {
            Some("Syntax: :sts [namespace | -A] [/regex] [-l key=val]")
        }
        "ds" | "daemonset" | "daemonsets" => {
            Some("Syntax: :ds [namespace | -A] [/regex] [-l key=val]")
        }
        "svc" | "service" | "services" => {
            Some("Syntax: :svc [namespace | -A] [/regex] [-l key=val]")
        }
        "no" | "node" | "nodes" => Some("Syntax: :nodes [/regex | name] [-l key=val]"),
        "ev" | "event" | "events" => Some("Syntax: :ev [namespace | -A] [/regex]"),
        "logs" | "log" => Some("Syntax: :logs [ns/]<pod-or-deploy> [container] [-p|--previous]"),
        "exec" | "sh" | "shell" => {
            Some("Syntax: :exec [ns/]<pod> [container]  (gated by SafetyGuard & RBAC)")
        }
        "pf" | "port-forwards" | "portforward" => {
            Some("Syntax: :pf  OR  :pf [ns/]<svc-or-pod> <remote_port>[:<local_port>]")
        }
        "scale" => {
            Some("Syntax: :scale [ns/]<deployment-or-sts> <replicas>  (always via SafetyGuard)")
        }
        "diff" => Some("Syntax: :diff [ns1/]<name1> [ns2/]<name2>"),
        "prom" | "promql" => Some("Syntax: :prom <promql-expression>"),
        "find" => Some("Syntax: :find <cross-cluster search query>"),
        "ns" | "namespace" | "namespaces" => Some("Syntax: :ns [<namespace> | -A | all | -]"),
        "ctx" | "context" => Some("Syntax: :ctx [<cluster-name> | -]"),
        "crossplane" | "xplane" | "xp" => Some(
            "Syntax: :crossplane  (Claim -> XR -> Composition -> Pipeline -> Managed Resource DAG)",
        ),
        "what-if" | "whatif" | "preflight" => {
            Some("Syntax: :what-if  (Pre-flight 6-dimension mutation impact simulator)")
        }
        "traces" | "otlp" | "trace" => {
            Some("Syntax: :traces  (Opt-in local loopback OTLP gRPC/HTTP receiver & waterfall)")
        }
        "dns-probe" | "dns_probe" | "dnsprobe" | "dns" => {
            Some("Syntax: :dns-probe  (Read-only CoreDNS, Service/Endpoints/NetPol & ndots audit)")
        }
        "auth-health" | "auth_health" | "authhealth" => Some(
            "Syntax: :auth-health  (Offline kubeconfig X.509 cert expiry, exec PATH & TLS hygiene)",
        ),
        "compare" | "env-compare" | "env-diff" | "env_compare" => Some(
            "Syntax: :compare  (Multi-cluster Dev/Staging/Prod compare matrix — Secret keys only)",
        ),
        "rca" | "playbook" | "playbooks" | "diagnose" => {
            Some("Syntax: :rca  (100% offline deterministic incident RCA playbooks & dossier)")
        }
        "kueue" | "jobset" | "jobsets" => {
            Some("Syntax: :kueue  (Kueue GPU queues, admission explanations & JobSets)")
        }
        "as" | "impersonate" | "view-as" => Some(
            "Syntax: :as [user | system:serviceaccount:ns:name | clear]  (Session-only RBAC impersonation)",
        ),
        "layers" | "oci-layers" => {
            Some("Syntax: :layers  (Open Dive-style OCI image layer inspector in Inspector)")
        }
        _ => None,
    }
}

/// Per-instance command history, MRU palette ranking, and recently inspected resources (`U-10`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaletteHistoryState {
    /// Most-recent-first ring buffer of executed `:command` strings (capped at `MAX_COMMAND_HISTORY`).
    pub k9s_history: VecDeque<String>,
    /// Current cursor index while cycling history via Up/Down in `:mode`.
    pub history_cursor: Option<usize>,
    /// Most-recent-first ring buffer of executed palette item IDs (capped at `MAX_MRU_PALETTE_IDS`).
    pub mru_palette_ids: VecDeque<String>,
    /// Monotonic counter bumped whenever `mru_palette_ids` changes.
    pub mru_revision: u64,
    /// Most-recent-first ring buffer of recently inspected resources (capped at `MAX_RECENT_INSPECTED`).
    pub recent_inspected_keys: VecDeque<ObjectKey>,
}

impl PaletteHistoryState {
    /// Records an executed `:command` string (normalized with leading `:`), deduplicating older hits.
    pub fn record_command(&mut self, raw: &str) {
        let trimmed = raw.trim().trim_start_matches(':').trim();
        if trimmed.is_empty() {
            return;
        }
        let normalized = format!(":{trimmed}");
        self.k9s_history.retain(|entry| entry != &normalized);
        self.k9s_history.push_front(normalized);
        while self.k9s_history.len() > MAX_COMMAND_HISTORY {
            self.k9s_history.pop_back();
        }
        self.history_cursor = None;
    }

    /// Records a palette item ID for MRU ranking.
    pub fn record_palette_id(&mut self, id: &str) {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return;
        }
        self.mru_palette_ids.retain(|existing| existing != trimmed);
        self.mru_palette_ids.push_front(trimmed.to_owned());
        while self.mru_palette_ids.len() > MAX_MRU_PALETTE_IDS {
            self.mru_palette_ids.pop_back();
        }
        self.mru_revision = self.mru_revision.wrapping_add(1).max(1);
    }

    /// Records a recently inspected `ObjectKey`.
    pub fn record_inspected(&mut self, key: ObjectKey) {
        self.recent_inspected_keys
            .retain(|existing| existing != &key);
        self.recent_inspected_keys.push_front(key);
        while self.recent_inspected_keys.len() > MAX_RECENT_INSPECTED {
            self.recent_inspected_keys.pop_back();
        }
    }

    /// Returns a positive MRU ranking boost for recently used palette item IDs (0 if not in MRU).
    #[must_use]
    pub fn mru_boost(&self, id: &str) -> i32 {
        self.mru_palette_ids
            .iter()
            .position(|entry| entry == id)
            .map_or(0, |pos| {
                let capped = pos.min(MAX_MRU_PALETTE_IDS);
                (MAX_MRU_PALETTE_IDS - capped) as i32
            })
    }

    /// Resets the Up/Down history navigation cursor.
    pub fn reset_cursor(&mut self) {
        self.history_cursor = None;
    }

    /// Steps backward (older) in `:command` history (Up arrow).
    pub fn step_history_up(&mut self) -> Option<&str> {
        if self.k9s_history.is_empty() {
            return None;
        }
        let next = match self.history_cursor {
            None => 0,
            Some(idx) => (idx + 1).min(self.k9s_history.len() - 1),
        };
        self.history_cursor = Some(next);
        self.k9s_history.get(next).map(String::as_str)
    }

    /// Steps forward (newer) in `:command` history (Down arrow). Returns `None` when exiting back
    /// to an empty prompt.
    pub fn step_history_down(&mut self) -> Option<&str> {
        let cur = self.history_cursor?;
        if cur == 0 {
            self.history_cursor = None;
            return None;
        }
        let next = cur - 1;
        self.history_cursor = Some(next);
        self.k9s_history.get(next).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceKindRef, ResourceUid};

    fn no_alias(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn parses_parameterized_po_namespace_all_regex_and_labels() {
        let cmd = parse_k9s_command(":po kube-system", no_alias)
            .unwrap()
            .unwrap();
        assert_eq!(
            cmd,
            ParsedK9sCommand::ResourceView {
                canonical_cmd: "po".to_owned(),
                args: ResourceFilterArgs {
                    namespace: Some(NamespaceArg::Named("kube-system".to_owned())),
                    filter_tokens: Vec::new(),
                },
            }
        );

        let all_re = parse_k9s_command(":po -A /api-server -l app=api,tier=web", no_alias)
            .unwrap()
            .unwrap();
        assert_eq!(
            all_re,
            ParsedK9sCommand::ResourceView {
                canonical_cmd: "po".to_owned(),
                args: ResourceFilterArgs {
                    namespace: Some(NamespaceArg::All),
                    filter_tokens: vec![
                        "/api-server/".to_owned(),
                        "-l app=api,tier=web".to_owned(),
                    ],
                },
            }
        );

        // Quoted label selector with spaces
        let quoted = parse_k9s_command(":deploy prod -l 'env in (prod,staging)'", no_alias)
            .unwrap()
            .unwrap();
        if let ParsedK9sCommand::ResourceView {
            canonical_cmd,
            args,
        } = quoted
        {
            assert_eq!(canonical_cmd, "deploy");
            assert_eq!(args.namespace, Some(NamespaceArg::Named("prod".to_owned())));
            assert_eq!(
                args.joined_filter_query().as_deref(),
                Some("-l 'env in (prod,staging)'")
            );
        } else {
            panic!("expected ResourceView");
        }
    }

    #[test]
    fn cluster_scoped_nodes_treats_bare_arg_as_filter_not_namespace() {
        let cmd = parse_k9s_command(":nodes worker-1", no_alias)
            .unwrap()
            .unwrap();
        assert_eq!(
            cmd,
            ParsedK9sCommand::ResourceView {
                canonical_cmd: "no".to_owned(),
                args: ResourceFilterArgs {
                    namespace: None,
                    filter_tokens: vec!["worker-1".to_owned()],
                },
            }
        );

        let regex_nodes = parse_k9s_command(":no /gpu-node/", no_alias)
            .unwrap()
            .unwrap();
        assert_eq!(
            regex_nodes,
            ParsedK9sCommand::ResourceView {
                canonical_cmd: "no".to_owned(),
                args: ResourceFilterArgs {
                    namespace: None,
                    filter_tokens: vec!["/gpu-node/".to_owned()],
                },
            }
        );
    }

    #[test]
    fn parses_pf_logs_exec_scale_diff_and_prom() {
        assert_eq!(
            parse_k9s_command(":pf", no_alias).unwrap().unwrap(),
            ParsedK9sCommand::PortForward {
                target: None,
                namespace: None,
                remote_port: None,
                local_port: 0,
            }
        );

        assert_eq!(
            parse_k9s_command(":pf prod/api-svc 8080:18080", no_alias)
                .unwrap()
                .unwrap(),
            ParsedK9sCommand::PortForward {
                target: Some("api-svc".to_owned()),
                namespace: Some("prod".to_owned()),
                remote_port: Some(8080),
                local_port: 18080,
            }
        );

        assert_eq!(
            parse_k9s_command(":logs -p kube-system/coredns-0 coredns", no_alias)
                .unwrap()
                .unwrap(),
            ParsedK9sCommand::Logs {
                target: "coredns-0".to_owned(),
                namespace: Some("kube-system".to_owned()),
                container: Some("coredns".to_owned()),
                previous: true,
            }
        );

        assert_eq!(
            parse_k9s_command(":exec default/api-0 app", no_alias)
                .unwrap()
                .unwrap(),
            ParsedK9sCommand::Exec {
                target: "api-0".to_owned(),
                namespace: Some("default".to_owned()),
                container: Some("app".to_owned()),
            }
        );

        assert_eq!(
            parse_k9s_command(":scale prod/payments 5", no_alias)
                .unwrap()
                .unwrap(),
            ParsedK9sCommand::Scale {
                target: "payments".to_owned(),
                namespace: Some("prod".to_owned()),
                replicas: 5,
            }
        );
        assert!(parse_k9s_command(":scale payments -1", no_alias).is_err());
        assert!(parse_k9s_command(":scale payments abc", no_alias).is_err());
        assert!(parse_k9s_command(":pf api 0", no_alias).is_err());

        assert_eq!(
            parse_k9s_command(":diff dev/api prod/api", no_alias)
                .unwrap()
                .unwrap(),
            ParsedK9sCommand::Diff {
                left: "dev/api".to_owned(),
                right: "prod/api".to_owned(),
            }
        );

        assert_eq!(
            parse_k9s_command(":prom up == 0", no_alias)
                .unwrap()
                .unwrap(),
            ParsedK9sCommand::PromQl {
                expr: "up == 0".to_owned(),
            }
        );
    }

    #[test]
    fn alias_resolution_applies_before_parameter_parsing() {
        let cmd = parse_k9s_command(":pp kube-system /coredns", |alias| {
            (alias == "pp").then(|| "po".to_owned())
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            cmd,
            ParsedK9sCommand::ResourceView {
                canonical_cmd: "po".to_owned(),
                args: ResourceFilterArgs {
                    namespace: Some(NamespaceArg::Named("kube-system".to_owned())),
                    filter_tokens: vec!["/coredns/".to_owned()],
                },
            }
        );
    }

    #[test]
    fn palette_prefix_and_syntax_hints_work() {
        assert_eq!(
            parse_palette_prefix(">scale"),
            (PaletteFilterScope::Actions, "scale".to_owned())
        );
        assert_eq!(
            parse_palette_prefix("@prod"),
            (PaletteFilterScope::ClustersAndWorkspaces, "prod".to_owned())
        );
        assert_eq!(
            parse_palette_prefix("#kube-system"),
            (PaletteFilterScope::Namespaces, "kube-system".to_owned())
        );
        assert_eq!(
            parse_palette_prefix("!my-plugin"),
            (PaletteFilterScope::Plugins, "my-plugin".to_owned())
        );
        assert!(syntax_hint_for_input(":scale deploy 3", true).is_some());
        assert!(syntax_hint_for_input(":po -A", true).is_some());
        assert!(syntax_hint_for_input("", false).is_some());
    }

    #[test]
    fn command_history_ring_buffer_mru_and_recent_keys() {
        let mut h = PaletteHistoryState::default();
        h.record_command(":po kube-system");
        h.record_command("deploy -A");
        h.record_command(":po kube-system"); // deduplicated to front

        assert_eq!(h.k9s_history.len(), 2);
        assert_eq!(h.step_history_up(), Some(":po kube-system"));
        assert_eq!(h.step_history_up(), Some(":deploy -A"));
        assert_eq!(h.step_history_up(), Some(":deploy -A")); // clamped
        assert_eq!(h.step_history_down(), Some(":po kube-system"));
        assert_eq!(h.step_history_down(), None); // back to blank prompt

        // Ring buffer cap enforcement
        for i in 0..80 {
            h.record_command(&format!(":po ns-{i}"));
        }
        assert_eq!(h.k9s_history.len(), MAX_COMMAND_HISTORY);

        // MRU boost ordering
        h.record_palette_id("cmd::san");
        h.record_palette_id("cmd::po");
        assert!(h.mru_boost("cmd::po") > h.mru_boost("cmd::san"));
        assert_eq!(h.mru_boost("cmd::never"), 0);

        // Recent inspected keys cap
        for i in 0..15 {
            h.record_inspected(ObjectKey {
                cluster_id: ClusterId::from("c1"),
                kind: ResourceKindRef::pod(),
                namespace: Some("default".to_owned()),
                name: format!("pod-{i}"),
                uid: ResourceUid::from(format!("uid-{i}")),
            });
        }
        assert_eq!(h.recent_inspected_keys.len(), MAX_RECENT_INSPECTED);
        assert_eq!(h.recent_inspected_keys[0].name, "pod-14");
    }

    #[test]
    fn execute_k9s_command_end_to_end_parameterized_and_safety_guard() {
        use crate::state::{ActiveView, BottomDockTab, ClusterRuntimeState, GuiState};
        use clustivo_types::{
            AppConfig, ClusterCatalogEntry, ClusterEnvironment, ClusterUserSettings,
            ClusterWorkspaceDef, CoreCommand, HealthLevel, NamespaceScope, PlatformProfile,
            PluginActionDef, PortForwardId, PortForwardSpec, PortForwardTarget, ResourceRecord,
            SavedPromQlSnippet,
        };

        let mut cfg = AppConfig::default();
        cfg.cluster_overrides.insert(
            ClusterId::from("prod-1"),
            ClusterUserSettings {
                environment: ClusterEnvironment::Production,
                ..Default::default()
            },
        );
        cfg.cluster_workspaces.push(ClusterWorkspaceDef {
            id: "ws-core".to_owned(),
            name: "Core Platform".to_owned(),
            cluster_ids: vec![ClusterId::from("prod-1")],
            default_namespaces: vec!["payments".to_owned()],
            color_hex: None,
        });

        let mut gui = GuiState::new(PlatformProfile::default(), cfg);
        let cid = ClusterId::from("prod-1");
        gui.cluster_order.push(cid.clone());
        let mut cs = ClusterRuntimeState {
            entry: ClusterCatalogEntry {
                cluster_id: cid.clone(),
                display_name: "prod-1".to_owned(),
                context_name: "prod-1".to_owned(),
                ..ClusterCatalogEntry::default()
            },
            ..ClusterRuntimeState::default()
        };
        cs.namespaces = vec![
            "default".to_owned(),
            "kube-system".to_owned(),
            "payments".to_owned(),
        ];
        let deploy_rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::deployment(),
                namespace: Some("payments".to_owned()),
                name: "checkout".to_owned(),
                uid: ResourceUid::from("uid-deploy-checkout"),
            },
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((2, 2)),
            created_at_epoch_ms: 1_000,
            ..ResourceRecord::default()
        };
        cs.resources_by_kind.insert(
            ResourceKindRef::deployment().canonical_key(),
            vec![deploy_rec.clone()],
        );
        gui.clusters.insert(cid.clone(), cs);
        gui.select_cluster_local(cid.clone());

        // 1. Parameterized `:po kube-system /coredns`
        let _ = gui
            .execute_k9s_command(":po kube-system /coredns")
            .expect("po parameterized");
        assert_eq!(gui.active_view, ActiveView::Workloads);
        assert_eq!(gui.active_kind.kind, "Pod");
        assert_eq!(
            gui.namespace_scope,
            NamespaceScope::Named("kube-system".to_owned())
        );
        assert_eq!(gui.filter_query, "/coredns/");
        assert!(gui.filter_error.is_none());

        // 2. Parameterized `:deploy -A -l app=api`
        let _ = gui
            .execute_k9s_command(":deploy -A -l app=api")
            .expect("deploy -A -l");
        assert_eq!(gui.active_kind.kind, "Deployment");
        assert_eq!(gui.namespace_scope, NamespaceScope::All);
        assert_eq!(gui.filter_query, "-l app=api");

        // 3. `:logs payments/checkout` resolves cached Deployment as Workload log stream
        let log_cmds = gui
            .execute_k9s_command(":logs payments/checkout")
            .expect("logs workload");
        assert!(gui.bottom_dock_open);
        assert_eq!(gui.bottom_dock_tab, BottomDockTab::Logs);
        assert!(log_cmds.iter().any(|c| matches!(
            c,
            CoreCommand::StartLogStream(spec) if spec.namespace == "payments"
        )));

        // 4. `:pf payments/checkout 8080:18080` starts loopback tunnel
        let pf_cmds = gui
            .execute_k9s_command(":pf payments/checkout 8080:18080")
            .expect("pf parameterized");
        assert_eq!(gui.bottom_dock_tab, BottomDockTab::PortForwards);
        assert!(pf_cmds.iter().any(|c| matches!(
            c,
            CoreCommand::StartPortForward(spec)
                if spec.local_host == "127.0.0.1"
                    && spec.local_port == 18080
                    && !spec.allow_non_loopback
        )));

        // 5. `:scale` on Production cluster MUST go through SafetyGuard (confirm modal, no bypass!)
        let scale_cmds = gui
            .execute_k9s_command(":scale payments/checkout 5")
            .expect("scale opens prod modal");
        assert!(
            scale_cmds.is_empty(),
            "Prod scale must not bypass confirmation modal"
        );
        let modal = gui
            .confirm_modal
            .as_ref()
            .expect("SafetyGuard confirmation modal must open for Prod :scale");
        assert!(modal.is_production);
        assert_eq!(modal.requires_typed_name.as_deref(), Some("checkout"));

        // 6. `:scale` under Global Read-Only MUST be blocked by SafetyGuard!
        gui.confirm_modal = None;
        gui.config.global_read_only = true;
        let ro_err = gui.execute_k9s_command(":scale payments/checkout 5");
        assert!(ro_err.is_err(), "Read-Only lock must block :scale");
        gui.config.global_read_only = false;

        // 7. History recorded and unified palette indexes plugins, workspaces, presets, snippets, recent
        assert!(!gui.palette_history.k9s_history.is_empty());
        gui.plugin_defs.push(PluginActionDef {
            id: "tail-events".to_owned(),
            name: "Tail Cluster Events".to_owned(),
            command: "kubectl".to_owned(),
            ..Default::default()
        });
        gui.saved_port_forwards.push(PortForwardSpec {
            id: PortForwardId::new("pf-saved-1"),
            cluster_id: cid.clone(),
            namespace: "payments".to_owned(),
            target: PortForwardTarget::Service {
                name: "checkout".to_owned(),
                service_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 8080,
            friendly_alias: None,
            auto_reconnect: true,
            allow_non_loopback: false,
        });
        gui.promql_snippets.push(SavedPromQlSnippet {
            id: "snip-err-rate".to_owned(),
            name: "HTTP 5xx Rate".to_owned(),
            query: "sum(rate(http_requests_total{code=~\"5..\"}[5m]))".to_owned(),
            ..Default::default()
        });
        gui.open_inspector_local(deploy_rec.key.clone(), crate::state::InspectorTab::Overview);

        // Prefix `!` returns only plugins
        gui.palette_query = "!tail-events".to_owned();
        let plugin_hits = gui.palette_items();
        assert!(!plugin_hits.is_empty());
        assert!(plugin_hits.iter().all(|i| i.badge == "plugin"));
        assert!(plugin_hits.iter().any(|i| i.id == "plugin:tail-events"));

        // Prefix `@` returns workspaces + clusters
        gui.palette_query = "@core".to_owned();
        let ws_hits = gui.palette_items();
        assert!(ws_hits.iter().any(|i| i.badge == "workspace"));

        // Prefix `#` returns namespaces only, ranking exact prefix match first
        gui.palette_query = "#payments".to_owned();
        let ns_hits = gui.palette_items();
        assert!(!ns_hits.is_empty());
        assert!(ns_hits.iter().all(|i| i.badge == "namespace"));
        assert_eq!(ns_hits[0].id, "ns:payments");

        // Unified search finds presets, PromQL snippets, recent resources, and history
        gui.palette_query = String::new();
        let all_items = gui.palette_items();
        assert!(all_items.iter().any(|i| i.badge == "pf-preset"));
        assert!(all_items.iter().any(|i| i.badge == "promql"));
        assert!(all_items.iter().any(|i| i.badge == "recent"));
        assert!(all_items.iter().any(|i| i.badge == "history"));

        // MRU boost floats executed palette item to top
        gui.palette_history.record_palette_id("cmd::san");
        gui.palette_query = String::new();
        let mru_items = gui.palette_items();
        assert_eq!(mru_items[0].id, "cmd::san");
    }
}
