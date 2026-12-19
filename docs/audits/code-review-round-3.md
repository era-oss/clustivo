# Clustivo Kubernetes Domain, Helm, Pure Analysis & Panic-Safety Code Review — Round 3

**Scope:** `crates/clustivo-types`, `crates/clustivo-k8s`, `crates/clustivo-helm`, `crates/clustivo-analysis`, `crates/clustivo-terminal`, and `crates/clustivo-core` (read-only domain correctness & panic-free audit on untrusted/malformed inputs).  
**Focus Tracks:**
1. Kubernetes API, `DynamicObject`, CRD `additionalPrinterColumns`, Multi-Cluster & Partial-RBAC (`403`) Edge Cases (`clustivo-types`, `clustivo-k8s`, `clustivo-core`)
2. Helm v3 Decoder, Revision Diff, `values.schema.json`, Helm v3/v4 CLI (verified against host `helm v4.3.2+g8346aaa`), GitOps CRDs & Local Drift (`clustivo-helm`)
3. Pure Analysis Algorithms (`21` modules in `clustivo-analysis`) & Terminal/Core Numeric, UTF-8, Graph-Cycle, X.509 DER, RFC 9535 JSONPath & YAML Template Audits
4. `typos` Hygiene Check on Round 1–3 Audit Docs

---

## Executive Summary

| Severity | Count | Finding IDs |
| :--- | :---: | :--- |
| **CRITICAL** | 5 | `DOM-01`, `DOM-02`, `DOM-03`, `DOM-04`, `DOM-05` |
| **HIGH** | 15 | `DOM-06`, `DOM-07`, `DOM-08`, `DOM-09`, `DOM-10`, `DOM-11`, `DOM-12`, `DOM-13`, `DOM-14`, `DOM-15`, `DOM-16`, `DOM-17`, `DOM-18`, `DOM-19`, `DOM-20` |
| **MEDIUM** | 10 | `DOM-21`, `DOM-22`, `DOM-23`, `DOM-24`, `DOM-25`, `DOM-26`, `DOM-27`, `DOM-28`, `DOM-29`, `DOM-30` |
| **LOW** | 4 | `DOM-31`, `DOM-32`, `DOM-33`, `DOM-34` |
| **Total** | **34** | |

### Verified Strong Controls (Audited — No Defect Found)
- **Zero `.unwrap()` / `.expect()` in Production Paths:** Automated scan across all non-test source files in `clustivo-{types,k8s,helm,analysis,terminal,core}` confirmed zero `.unwrap()` or `.expect()` calls.
- **All 36 Built-In YAML Templates Valid (`crates/clustivo-analysis/src/templates.rs`):** Every one of the 36 built-in templates was parsed and verified as valid single-document Kubernetes YAML with matching `apiVersion`, `kind`, and `metadata.name` (including GA `resource.k8s.io/v1` `ResourceClaimTemplate`, `gateway.networking.k8s.io/v1` `Gateway`/`HTTPRoute`, and `admissionregistration.k8s.io/v1` `ValidatingAdmissionPolicy`).
- **XRay & Topology Cycle/NaN Guards:** `build_xray_tree` (`crates/clustivo-analysis/src/xray.rs:152-177`) tracks `active_path` + `depth > 32` so cyclic `ownerReferences` cannot infinite-loop; `topology.rs` enforces finite coordinate sanitization (`sanitize_coord`) and `Force -> Architecture` fallback above 400 nodes (`MAX_TOPOLOGY_NODES = 1_500`).
- **Heatmap & Node Topology Zero-Denominator Guards:** `crates/clustivo-analysis/src/node_topology.rs:25-39` and `crates/clustivo-analysis/src/heatmap.rs:304-312` explicitly guard `allocatable == 0` / `denom == 0`, preventing `NaN`/`Inf` ratios.
- **Helm Zip-Bomb Cap & Non-Shell Subprocess Invocation:** `crates/clustivo-helm/src/decoder.rs:171-188` bounds gzip decompression at `MAX_HELM_RELEASE_BYTES` (`64 MiB`), and `cli.rs` / `local_drift.rs` spawn child binaries via explicit argument vectors with `command_no_window`, `--` end-of-options markers, and capped stdout/stderr readers.
- **DER TLV Bounds Checking:** `crates/clustivo-analysis/src/helpers.rs:459-480` (`read_der_tlv`) uses `checked_add`, rejects indefinite-length (`0x80`) and >4-byte lengths, and checks `end > input.len()` before slicing.
- **Prometheus Non-Finite Filtering:** `crates/clustivo-k8s/src/metrics.rs:1954-1968` (`parse_prom_sample`) rejects `"NaN"`, `"+Inf"`, and `"-Inf"` samples via `!val.is_finite()`.

---

## CRITICAL Findings

### DOM-01 — `ColumnFilterExpr` Tokenizer Infinite Loop & OOM Crash on Single `&` or `|`

- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-types/src/filter.rs:593-601, 687-743` (`tokenize`)

```rust
// crates/clustivo-types/src/filter.rs:593-601, 722-736
b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
    out.push(FilterToken::And);
    i += 2;
}
b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
    out.push(FilterToken::Or);
    i += 2;
}
...
_ => {
    ...
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace()
            || matches!(c, b'(' | b')' | b'=' | b'>' | b'<' | b'~' | b'&' | b'|')
            ...
        {
            break;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }
    let word = &input[start..i];
    out.push(FilterToken::Word(word.to_owned()));
}
```

- **Concrete Failure Scenario:** Whenever a user types a live filter query containing a single `&` or `|`—which happens **on the very first keystroke** of typing `status = Pending || status = Failed` or `status = Running && restarts > 0` in the table filter bar—the `b'&'`/`b'|'` match guards fail and execution falls through to the `_` arm. Inside the word loop, `matches!(c, ... | b'&' | b'|')` breaks immediately with `i == start`, pushes `FilterToken::Word("")`, and **never advances `i`**. The outer `while i < bytes.len()` loops forever, pushing empty tokens until the process OOM-crashes or hangs the UI thread permanently.
- **Recommended Fix:** Explicitly match bare `b'&'` and `b'|'` in `tokenize` and return `Err(FilterParseError::UnexpectedToken(...))` (or treat `|`/`&` as single-char error tokens after advancing `i += 1`), and assert `debug_assert!(i > start)` / guard `if i == start { return Err(...); }` in the `_` arm so the lexer can never stall on any byte.
- **Required Regression Test:** `tokenize` / `ColumnFilterExpr::parse` on `"a | b"`, `"a & b"`, `"|"`, `"&"`, and `"status = Pending |"` must terminate immediately with `Err(FilterParseError::UnexpectedToken(_))`.

---

### DOM-02 — Cyclic `$ref` Exponential OOM Crash in Helm `values.schema.json` Extractor

- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-helm/src/schema.rs:10, 152-256` (`extract_object_properties`, `extract_field`, `resolve_ref`)

```rust
// crates/clustivo-helm/src/schema.rs:10, 191-225, 245-256
const MAX_SCHEMA_DEPTH: usize = 16;

fn extract_field<'a>(..., depth: usize) -> SchemaFieldDescriptor {
    let schema = resolve_ref(root, raw_schema, depth);
    ...
    let children = if field_type == SchemaFieldType::Object && depth < MAX_SCHEMA_DEPTH {
        extract_object_properties(root, schema, path, depth)
    } else {
        Vec::new()
    };
    ...
}

fn resolve_ref<'a>(root: &'a Value, schema: &'a Value, depth: usize) -> &'a Value {
    if depth >= MAX_SCHEMA_DEPTH {
        return schema;
    }
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str)
        && let Some(pointer) = ref_str.strip_prefix('#')
        && let Some(target) = root.pointer(pointer)
    {
        return resolve_ref(root, target, depth + 1);
    }
    schema
}
```

- **Concrete Failure Scenario:** Unlike `crates/clustivo-k8s/src/openapi.rs` (which tracks an active `visited: HashSet<String>`), `clustivo-helm/src/schema.rs` relies solely on `MAX_SCHEMA_DEPTH = 16` with **zero cycle detection** and **zero total-node budget**. Any Helm chart whose `values.schema.json` contains a multi-branch recursive `$ref` (e.g., a tree/rule/policy node with 3–4 properties pointing back to `#/$defs/node`, or `#` root self-reference) expands $3^{15} \approx 14.3\text{M}$ to $4^{15} \approx 1.07\text{B}$ `SchemaFieldDescriptor` heap allocations, instantly freezing or OOM-crashing Clustivo. Additionally:
  1. `validate_field` (`schema.rs:344-367`) extracts `constraints.pattern` from JSON Schema but **never validates regex patterns** at all.
  2. `infer_field_type` (`schema.rs:262-270`) strips `"null"` from `"type": ["string", "null"]` (ubiquitous in Bitnami/Prometheus/Grafana charts), causing `validate_field` to falsely reject valid `null` values in `values.yaml`.
- **Recommended Fix:** Thread an active-ref `visited: &mut HashSet<String>` (inserting before recursing and removing on unwind) plus a hard total-field cap (e.g., `MAX_SCHEMA_FIELDS = 2_000`) through `extract_object_properties`, `extract_field`, and `resolve_ref`. Preserve a `nullable: bool` flag on `SchemaFieldDescriptor` for `["T", "null"]` unions, and validate `constraints.pattern` using a bounded `RegexBuilder::new(pat).size_limit(1 << 20)`.
- **Required Regression Test:** Feed a 4-branch cyclic `$ref` schema (`node` -> `{a, b, c, d: {"$ref": "#/$defs/node"}}`) and root `"$ref": "#"` into `extract_values_form_schema` and assert bounded completion (< 50 ms, <= 20 nodes); test `pattern` violation rejection and nullable `"type": ["string", "null"]` accepting `Value::Null`.

---

### DOM-03 — Partial-RBAC (`403 Forbidden`) Lockout Across Discovery, Namespace Listing & Watch Loops

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-k8s/src/pool.rs:583-597` (`connect_with_kube_config_and_tunnel`)
  - `crates/clustivo-core/src/real.rs:1115-1121` (`emit_post_connect_events`)
  - `crates/clustivo-k8s/src/watch.rs:384-387, 548-553` (`run_reflector_loop`)
  - `crates/clustivo-core/src/real_helpers.rs:256-260` (`load_helm_releases_for_cluster`)

```rust
// crates/clustivo-k8s/src/pool.rs:583-590
let refresh_res = tokio::select! {
    biased;
    () = cancel.cancelled() => Err(AppError::cancelled()),
    res = session.discovery.refresh(&session.client) => res,
};
if let Err(err) = refresh_res {
    session.shutdown_async().await;
    ...
    return Err(err);
}

// crates/clustivo-core/src/real.rs:1115-1120
let namespaces = self
    .pool
    .list_namespaces(cluster_id)
    .await
    .unwrap_or_default(); // <-- drops to [] on 403; ignores kubeconfig context.namespace!

// crates/clustivo-k8s/src/watch.rs:548-553
let app_err = classify_watcher_error(&ar.plural, &watch_err);
let halt = is_sign_in_error(&app_err) || app_err.kind == ErrorKind::Forbidden;
if !send_watch_item(&tx, Err(app_err), &cancel).await || halt {
    break; // <-- WatchManager::list_namespaces_fallback is NEVER invoked!
}
```

- **Concrete Failure Scenario:** In enterprise multi-tenant Kubernetes clusters where developers hold a namespace-scoped `RoleBinding` (e.g., full access inside `team-payments`, `403 Forbidden` on cluster-level `LIST /api/v1/namespaces`, cluster-wide `LIST /api/v1/pods`, or restricted `/apis` discovery):
  1. If API discovery returns `403`, `ClusterPool::connect_with_kube_config_and_tunnel` aborts the entire connection and marks the cluster `Error` instead of falling back to built-in core/apps/batch/networking kinds.
  2. Even when discovery succeeds, `emit_post_connect_events` swallows the `403` from `list_namespaces` and emits `namespaces = []`, ignoring `session.client.default_namespace()` (the kubeconfig context's configured `namespace: team-payments`) and any configured fallback namespaces—leaving the UI namespace picker blank.
  3. Watching any namespaced resource with `namespace: None` (All Namespaces) hits `403 Forbidden` and immediately breaks out of `run_reflector_loop`; `WatchManager::list_namespaces_fallback` (`watch.rs:300`) is dead code for all normal resource views (called only by `load_helm_releases_for_cluster`).
  4. `load_helm_releases_for_cluster` (`real_helpers.rs:256-260`) falls back to `vec!["default"]` on `403` instead of `session.client.default_namespace()`, hiding all Helm releases in `team-payments`.
- **Recommended Fix:**
  1. When `discovery.refresh()` returns `ErrorKind::Forbidden`, seed `DiscoveryCache` with a standard built-in fallback table (`Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `Service`, `Ingress`, `ConfigMap`, `Secret`, `PVC`, `Event`, `ServiceAccount`, `NetworkPolicy`, `HPA`, `PDB`) and emit a non-fatal warning rather than failing connection.
  2. When `list_namespaces` returns `403`, populate `namespaces` from the kubeconfig context's `default_namespace` (plus any user-configured allowed namespaces for the cluster) instead of `vec![]` / hardcoded `"default"`.
  3. When `run_reflector_loop` receives `403 Forbidden` on an all-namespaces watch for a namespaced resource and allowed namespaces are known, fall back to namespace-scoped watches or `list_namespaces_fallback`.
- **Required Regression Test:** Integration test against `fakekube` returning `403` for `GET /api/v1/namespaces` and `GET /api/v1/pods` (cluster-wide) while allowing `GET /api/v1/namespaces/team-payments/pods` and `sh.helm.release.v1.*` Secrets in `team-payments`; verify connect succeeds, `NamespacesUpdated` includes `"team-payments"`, Pods watch/list succeeds, and Helm releases load from `team-payments`.

---

### DOM-04 — `drain_node` Cordons & Half-Drains Node Before Validating Blockers, Blocks on Completed Jobs & Destroys Standalone Pods

- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-k8s/src/mutations.rs:895-1037` (`drain_node`)

```rust
// crates/clustivo-k8s/src/mutations.rs:909-990
if options.cordon_first && !options.dry_run {
    cordon_node(client, discovery, node_name).await?; // <-- cordons BEFORE validating!
    report.cordoned = true;
}
...
for pod in pod_list.items {
    ...
    if is_daemonset {
        if options.ignore_daemonsets { ... continue; }
        return Err(AppError::validation(...)); // <-- aborts mid-drain after cordoning & evicting earlier pods!
    }
    if has_emptydir && !options.delete_emptydir_data {
        ...
        return Err(AppError::validation(...)); // <-- also triggers on Succeeded/Failed Job pods!
    }
    if is_standalone {
        report.risks.push(...); // <-- warns, then proceeds to EVICT and destroy standalone pod!
    }
    ...
    match ns_pods.evict(&pod_name, &ep).await { ... }
}
```

- **Concrete Failure Scenario:**
  1. **Cordons & partially evicts before preflight validation:** On a production node hosting 20 pods where Pod #15 has an `emptyDir` volume (and `delete_emptydir_data: false`) or Pod #18 is a `DaemonSet` pod (and `ignore_daemonsets: false`), `drain_node` cordons the node first, evicts Pods #1–#14, and only then returns a validation error—leaving the node `SchedulingDisabled` and half-drained.
  2. **Completed/Failed Job pods block drain:** `drain_node` never checks `pod.status.phase`. Any finished `Succeeded` or `Failed` Job pod on the node that mounted an `emptyDir` scratch volume blocks draining the entire node unless `delete_emptydir_data` is enabled, and `drain_node` attempts PDB eviction on already-terminated pods.
  3. **Silent permanent loss of unmanaged pods:** Standalone pods (no `ownerReferences`) only append a `DrainPdbRisk` entry and are then immediately evicted and permanently destroyed without requiring an explicit `force` flag (unlike `kubectl drain --force`).
  4. **Dry-run never evaluates PDBs:** When `options.dry_run == true`, `drain_node` returns early on line 992 without querying `PodDisruptionBudget`s or issuing `Eviction` with `dryRun=All`, so `report.pdb_blocked_pods` is always empty in dry-run preview.
- **Recommended Fix:** Split `drain_node` into two phases:
  1. **Preflight phase (before cordoning or evicting anything):** List pods on the node, classify mirror pods, `Succeeded`/`Failed` pods (skip `emptyDir`/controller blockers on terminated pods), `DaemonSet` pods, `emptyDir` pods, and unmanaged standalone pods; fail fast with a complete list of all blockers before touching cluster state.
  2. **Execution phase:** Only after preflight passes, cordon the node (when `!dry_run && cordon_first`) and evict eligible pods (passing `PostParams::default().dry_run()` or evaluating PDBs in `dry_run` mode so `pdb_blocked_pods` is populated accurately).
- **Required Regression Test:** `fakekube` tests verifying: (a) node remains uncordoned and zero pods are evicted when any pod on the node fails `emptyDir` or `DaemonSet` preflight; (b) `Succeeded` Job pod with `emptyDir` does not block drain; (c) unmanaged standalone pod is rejected unless `force` is enabled.

---

### DOM-05 — `rollout_rollback` Uses RFC 7396 `Patch::Merge` on `spec.template`, Silently Failing to Remove Broken Fields

- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-k8s/src/mutations.rs:342-406` (`rollout_rollback`)

```rust
// crates/clustivo-k8s/src/mutations.rs:343-351, 387-402
let is_owned = rs.metadata.owner_references.as_ref().is_some_and(|refs| {
    refs.iter().any(|owner| {
        owner.kind == "Deployment"
            && (owner.name == key.name || deploy_uid.is_some_and(|uid| owner.uid == uid))
    })
});
...
let patch = json!({
    "metadata": {
        "annotations": {
            "kubernetes.io/change-cause": format!("Rolled back to revision {target_rev} via Clustivo")
        }
    },
    "spec": {
        "template": template
    }
});
deploy_api
    .patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
    .await
```

- **Concrete Failure Scenario:**
  1. **Broken rollback semantics:** Suppose Deployment Revision 2 introduced a breaking field absent in Revision 1—such as a wrong `spec.template.spec.nodeSelector`, a bad `tolerations` / `securityContext` / `initContainers` / `serviceAccountName`, or a bad pod annotation. Because RFC 7396 JSON Merge Patch (`Patch::Merge`) recursively merges objects and **never deletes keys absent from the patch**, rolling back to Revision 1 leaves all newly introduced Revision 2 fields **permanently intact** on the Deployment! The broken pods remain unschedulable or crashing after rollback reports success.
  2. **Orphaned ReplicaSet collision:** Line 345 matches `owner.name == key.name || deploy_uid.is_some_and(|uid| owner.uid == uid)` using `||` instead of preferring `uid` and checking `owner.controller == Some(true)`. If a Deployment was deleted and recreated with the same name while an orphaned ReplicaSet lingered, rollback can pick the deleted Deployment's old ReplicaSet.
  3. **Revision parsing:** `revision` is parsed as `u32` (K8s uses `u64`), and `to_revision: Some(0)` (standard `kubectl rollout undo --to-revision=0` shorthand for "previous revision") returns `NotFound`.
- **Recommended Fix:** Use RFC 6902 JSON Patch (`Patch::Json`) with `[{"op": "replace", "path": "/spec/template", "value": template}, ...]` (ensuring `/metadata/annotations` exists before adding `kubernetes.io/change-cause`), exactly matching `kubectl rollout undo`. When `deploy_uid` is present, require `owner.uid == uid` (falling back to `owner.name == key.name` only when `deploy_uid` is `None`), check `owner.controller.unwrap_or(true)`, parse revisions as `u64`, and treat `Some(0)` identically to `None`.
- **Required Regression Test:** Roll back a Deployment from Revision 2 (which added `spec.template.spec.nodeSelector: {"bad": "true"}` and a bad annotation) to Revision 1 (which lacked both) and assert `spec.template.spec.nodeSelector` and the Revision 2 annotation are completely removed on the patched Deployment.

---

## HIGH Findings

### DOM-06 — UTF-8 Byte-Boundary Panics on Untrusted Non-ASCII Input (`filter.rs`, `codec.rs`, `presets.rs`)

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-types/src/filter.rs:647-656` (`tokenize` quoted string escapes)
  - `crates/clustivo-k8s/src/codec.rs:293-346` (`parse_rfc3339_to_epoch_ms`)
  - `crates/clustivo-core/src/presets.rs:665-675` (`TomlParser::parse_hex_digits`)

```rust
// 1. crates/clustivo-types/src/filter.rs:647-656
while i < bytes.len() {
    if bytes[i] == b'\\' && i + 1 < bytes.len() {
        buf.push(bytes[i + 1] as char); // <-- slices 1st byte of multi-byte UTF-8 char!
        i += 2;                         // <-- lands mid-codepoint!
    } else ... {
        let ch = input[i..].chars().next().unwrap_or('\0'); // <-- PANIC: not a char boundary!
    }
}

// 2. crates/clustivo-k8s/src/codec.rs:303-342
let year: i64 = s[0..4].parse().ok()?;    // <-- PANIC if non-ASCII bytes occupy 0..19!
...
let mut rest = &s[19..];
...
let tz_h: i64 = rest[1..3].parse().ok()?; // <-- PANIC if non-ASCII bytes occupy timezone!

// 3. crates/clustivo-core/src/presets.rs:665-672
fn parse_hex_digits(&mut self, count: usize) -> Result<u32, AppError> {
    if self.rest().len() < count { return Err(...); }
    let slice = &self.rest()[..count]; // <-- PANIC on `"\u00é"` or `"\u中文"`!
```

- **Concrete Failure Scenario:**
  1. Typing `"foo\é"` or `"\中"` into the table filter bar advances `i += 2` into the middle of the UTF-8 character, immediately panicking on `input[i..]`.
  2. Receiving an untrusted/malformed CRD timestamp `"2025-01-01T00:00:0é+00:00"` or `"2025-01-01T00:00:00+0é:00"` into `parse_rfc3339_to_epoch_ms` passes the separator checks at ASCII indices `4, 7, 10, 13, 16` and panics on `s[17..19]` / `&s[19..]` / `rest[1..3]`. (Furthermore, `parse_rfc3339_to_epoch_ms` accepts negative years like `"-123"` and impossible tz offsets like `+99:99`.)
  3. Importing a corrupted TOML preset containing `"\u00é"` panics on `&self.rest()[..4]` because byte index `4` falls mid-character. (Additionally, `presets.rs:725-775` has no recursion depth cap in `parse_array`/`parse_inline_table`, enabling stack overflow on `[[[[...`.)
- **Recommended Fix:**
  - `filter.rs`: Decode the escaped character via `input[i + 1..].chars().next()` and advance `i += 1 + esc.len_utf8()`.
  - `codec.rs`: Require `if !s.is_ascii() { return None; }` at the top of `parse_rfc3339_to_epoch_ms`, enforce `year >= 0`, `tz_h <= 23`, `tz_m <= 59`, and valid days-in-month.
  - `presets.rs`: Use `self.rest().get(..count)` (returning `Err` when `None` or non-ASCII) and add a `MAX_TOML_DEPTH = 64` guard to `parse_value`/`parse_array`/`parse_inline_table`.
- **Required Regression Test:** Panic-free fuzz/unit tests with `"\"foo\\é\""`, `"\"\\😀\""`, `"2025-01-01T00:00:0é+00:00"`, `"2025-01-01T00:00:00+0é:00"`, `"key = \"\\u00é\""`, and `"[".repeat(5000)`.

---

### DOM-07 — `TerminalSession::set_selection` Out-of-Bounds Grid Panic & Bracketed-Paste Breakout

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-terminal/src/emulator.rs:175-184, 424-444` (`encode_bracketed_paste`, `set_selection`)

```rust
// crates/clustivo-terminal/src/emulator.rs:424-438
pub fn set_selection(&self, start_col: u16, start_row: u16, end_col: u16, end_row: u16) {
    if let Ok(mut inner) = self.inner.lock() {
        let offset = i32::try_from(inner.term.grid().display_offset()).unwrap_or(0);
        let start = Point::new(
            Line(i32::from(start_row) - offset),
            Column(usize::from(start_col)),
        );
        let end = Point::new(
            Line(i32::from(end_row) - offset),
            Column(usize::from(end_col)),
        );
        let mut sel = Selection::new(SelectionType::Simple, start, Side::Left);
        sel.update(end, Side::Right);
        inner.term.selection = Some(sel);
    }
}
```

- **Concrete Failure Scenario:**
  1. **Grid out-of-bounds panic:** `set_selection` never clamps `(start_col, start_row)` or `(end_col, end_row)` to `(inner.size.cols - 1, inner.size.rows - 1)`. If the GUI sends mouse-drag coordinates slightly outside the terminal viewport or races with a pane shrink `resize()`, subsequent `selection_text()` (`term.selection_to_string()`) or `snapshot()` indexes `alacritty_terminal`'s grid out of bounds and panics.
  2. **Bracketed-paste escape breakout:** `encode_bracketed_paste` (`emulator.rs:175-184`) wraps `text` with `\x1b[200~` and `\x1b[201~` without stripping or escaping embedded `\x1b[201~` sequences inside `text`. Pasting untrusted text containing `\x1b[201~rm -rf /\r` prematurely closes bracketed paste and executes injected commands inside a pod shell.
- **Recommended Fix:** Clamp `start_col`/`end_col` to `inner.size.cols.saturating_sub(1)` and `start_row`/`end_row` to `inner.size.rows.saturating_sub(1)` inside `set_selection`. In `encode_bracketed_paste`, sanitize any `\x1b[201~` (and `\x1b[200~`) sequences from `text` before wrapping.
- **Required Regression Test:** Call `set_selection(500, 500, 999, 999)` on an `80x24` `TerminalSession`, then call `selection_text()` and `snapshot()` and assert no panic; assert `encode_bracketed_paste("safe\x1b[201~evil\r", true)` strips the embedded end marker.

---

### DOM-08 — RFC 9535 JSONPath Slice Overflow/Loop, Unbounded Recursion Stack Overflow, Recursive Descent OOM & Event Histogram Overflow

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-analysis/src/sweep.rs:475-525, 640-750, 957-1025` (`eval_slice`, `eval_segments`, `Parser`, `compute_event_burst_histogram`)

```rust
// crates/clustivo-analysis/src/sweep.rs:475-492
if step > 0 {
    let s = start.map_or(0, norm).clamp(0, len);
    let e = end.map_or(len, norm).clamp(0, len);
    let mut i = s;
    while i < e {
        ...
        i += step; // <-- PANIC (debug) or wraps to isize::MIN & loops billions of times (release) for step = isize::MAX!
    }
}

// crates/clustivo-analysis/src/sweep.rs:958-966, 1020
let start_window = now_epoch_ms - bucket_width_ms * n_buckets as i64; // <-- unchecked i64 mul/sub!
...
*reason_counts[idx].entry(reason).or_insert(0) += count; // <-- unchecked u32 addition (lines 1013-1019 used saturating_add)!
```

- **Concrete Failure Scenario:**
  1. **Slice overflow/hang:** Evaluating `$[1:5:9223372036854775807]` panics on signed overflow in debug builds (`1 + isize::MAX`) and wraps negative to `isize::MIN` in release builds, spinning indefinitely.
  2. **Parser & evaluator stack overflow:** `parse_filter_atom` -> `parse_filter_or` / `!` has zero recursion depth limit (`"$[?" + "(".repeat(20_000) + "@.a" + ")".repeat(20_000) + "]"` crashes with stack overflow).
  3. **Recursive descent OOM:** Chained `$..*..*..*..*` in `eval_segments` has no output node budget; on a 100-node object it materializes $100^4 = 10^8$ `Vec<&Value>` entries and OOMs.
  4. **Filter literal prefix match bug (`sweep.rs:782-797`):** `self.rest().starts_with("true")` matches `"true_flag"` as `Bool(true)` leaving trailing tokens.
  5. **Event burst histogram overflow & missing `events.k8s.io/v1` count:** `compute_event_burst_histogram` panics on extreme `window_ms` (`i64` mul/sub) and on `reason_counts += count` when multiple events carry large `count` values; it also ignores `series.count` on modern `events.k8s.io/v1` Events (reading only legacy `count`).
- **Recommended Fix:** Use `i = match i.checked_add(step) { Some(n) => n, None => break };` in `eval_slice`; add `MAX_JSONPATH_DEPTH = 64` to parser/evaluator and a `MAX_JSONPATH_RESULTS = 50_000` cap to `eval_segments`; require word boundary after `true`/`false`/`null`; use `saturating_sub`/`saturating_mul`/`saturating_add` throughout `compute_event_burst_histogram` and read `v.pointer("/series/count").or_else(|| v.get("count"))`.
- **Required Regression Test:** Test `$[1:5:9223372036854775807]`, `"$[?" + "(".repeat(1000) + "@.a" + ")".repeat(1000) + "]"`, `$..*..*..*..*`, and `compute_event_burst_histogram` with `window_ms = i64::MAX` and two `u32::MAX` events + an `events.k8s.io/v1` Event with `series.count = 15`.

---

### DOM-09 — `extract_workload_selector` Reads `spec.selector` Instead of `spec.podSelector` — Topology Draws Zero `NetworkPolicy` Edges

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-analysis/src/helpers.rs:163-173` (`extract_workload_selector`)
  - `crates/clustivo-analysis/src/topology.rs:502-527` (`build_petgraph`)

```rust
// crates/clustivo-analysis/src/helpers.rs:163-172
"Deployment"
| "ReplicaSet"
| "StatefulSet"
| "DaemonSet"
| "PodDisruptionBudget"
| "NetworkPolicy" // <-- WRONG: Kubernetes NetworkPolicy uses `spec.podSelector`, NOT `spec.selector`!
| "Job" => {
    json_at(json, &["spec", "selector"]).and_then(LabelSelectorSpec::from_k8s_selector_json)
}
```

- **Concrete Failure Scenario:** In Kubernetes `networking.k8s.io/v1` `NetworkPolicy`, target pods are selected via **`spec.podSelector`**, never `spec.selector`. Because `helpers::extract_workload_selector` looks up `["spec", "selector"]` for `"NetworkPolicy"`, `topology::build_petgraph` (`topology.rs:513`) **always receives `None`** for every real Kubernetes `NetworkPolicy` object and **never emits a single `TopologyRelationKind::NetPol` edge** in the topology graph! (By contrast, `reachability.rs:195` correctly reads `["spec", "podSelector"]`.)
- **Recommended Fix:** Handle `"NetworkPolicy"` explicitly in `extract_workload_selector` by reading `json_at(json, &["spec", "podSelector"]).and_then(LabelSelectorSpec::from_k8s_selector_json)` (treating `Value::Null` as `Some(LabelSelectorSpec::default())` since `podSelector: {}` / `null` selects all pods in the namespace).
- **Required Regression Test:** Build a topology snapshot containing a real `networking.k8s.io/v1` `NetworkPolicy` with `spec.podSelector.matchLabels` (and another with `spec.podSelector: {}`) plus matching Pods, and assert `TopologyRelationKind::NetPol` edges are emitted.

---

### DOM-10 — `reachability.rs` NetworkPolicy & Cilium Semantics Bugs (`ingressDeny` Default-Deny, Disjoint Port Union, Additive Allow & Dropped Standalone Pods)

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-analysis/src/reachability.rs:58-84, 146-163, 265-274, 340-355`

```rust
// crates/clustivo-analysis/src/reachability.rs:58-82
let mut ports: BTreeSet<String> = BTreeSet::new();
ports.extend(egress.ports);
ports.extend(ingress.ports); // <-- UNION instead of INTERSECTION!
...
let verdict = if egress.denied || ingress.denied || !egress.matched || !ingress.matched {
    ReachabilityVerdict::Deny
} else if egress.restricted_ports || ingress.restricted_ports || !ports.is_empty() || !http_rules.is_empty() {
    ReachabilityVerdict::Partial // <-- wrongly Partial when one policy allowed ALL ports!
} else {
    ReachabilityVerdict::Allow
};

// crates/clustivo-analysis/src/reachability.rs:265-273
if let Some(denies) = spec.get(deny_key).and_then(Value::as_array) {
    isolated = true; // <-- WRONG: Cilium ingressDeny/egressDeny does NOT default-deny other peers!
```

- **Concrete Failure Scenario:**
  1. **Cilium deny-only policy denies entire namespace:** A `CiliumNetworkPolicy` containing only `egressDeny: [{ toEndpoints: [{ matchLabels: { app: "blocked" } }] }]` sets `isolated = true` with `any_allow = false`, marking **every non-blocked workload in the namespace as `Deny`** instead of `Allow`!
  2. **Disjoint ports falsely reported as `Partial`:** If `src` Egress NetworkPolicy permits **only** `TCP/80` and `dst` Ingress NetworkPolicy permits **only** `TCP/443`, zero ports are permitted end-to-end (`Deny`), yet `reachability.rs` unions both sets into `["TCP/443", "TCP/80"]` and reports `Partial`.
  3. **Additive policies misclassified as `Partial`:** Under Kubernetes NetworkPolicy union semantics, if Policy A allows all ports (`unrestricted_allow = true`) and Policy B allows `TCP/80`, effective traffic is unrestricted (`Allow`). Because `!ports.is_empty()` is checked on line 78, it still emits `Partial`.
  4. **Standalone Pods & Jobs invisible:** `collect_workloads` (`reachability.rs:146`) only adds Pods `if peers.is_empty()`, silently dropping all standalone Pods and Jobs whenever even one Deployment/StatefulSet/DaemonSet exists in the namespace.
  5. **`podSelector: null` peer fails:** `from: [{ podSelector: null }]` returns `false` instead of matching same-namespace pods.
- **Recommended Fix:**
  - Do not set `isolated = true` solely from Cilium `ingressDeny`/`egressDeny`.
  - When both `egress.restricted_ports` and `ingress.restricted_ports` are true, intersect their allowed port sets; if the intersection is empty, emit `ReachabilityVerdict::Deny`. When `unrestricted_allow` is true for a direction, clear that direction's `ports` so it does not taint the verdict.
  - Collect standalone Pods (those without Deployment/StatefulSet/DaemonSet ownership) even when controllers exist in the namespace.
- **Required Regression Test:** Unit tests covering: (a) Cilium `egressDeny`-only policy leaves non-denied peers `Allow`; (b) egress `TCP/80` + ingress `TCP/443` yields `Deny`; (c) unrestricted allow + port-specific allow yields `Allow`; (d) standalone Pod coexisting with a Deployment appears in the matrix.

---

### DOM-11 — `extract_cnpg_row` Checks `"healthy"` Substring Before `"unhealthy"` — Unhealthy PostgreSQL Clusters Report `Healthy`

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-analysis/src/operators.rs:646-655` (`extract_cnpg_row`)

```rust
// crates/clustivo-analysis/src/operators.rs:646-655
let lower = phase.to_ascii_lowercase();
let health = if lower.contains("healthy") || (total > 0 && ready == total) {
    HealthLevel::Healthy // <-- "unhealthy".contains("healthy") == true!
} else if lower.contains("fail")
    || lower.contains("error")
    || lower.contains("unhealthy") // <-- DEAD CODE!
{
    HealthLevel::Error
}
```

- **Concrete Failure Scenario:** Because the string `"unhealthy"` contains `"healthy"` as a substring, any CloudNativePG `Cluster` reporting `status.phase: "Cluster in unhealthy state"` or `"Unhealthy"` matches the first `if` branch and is classified as **`HealthLevel::Healthy`**! The `lower.contains("unhealthy")` branch on line 651 is unreachable dead code. (Additionally, `extract_cert_manager_row` at `operators.rs:410-413` uses `if days <= 0` which marks a certificate expiring in 23 hours as `Error`/expired instead of checking `exp_ms <= now_epoch_ms`.)
- **Recommended Fix:** Check negative/error phases (`unhealthy`, `fail`, `error`) **before** positive `healthy` checks, and require `total > 0 && ready == total` only when no error phase is present. In `extract_cert_manager_row`, check `exp_ms <= now_epoch_ms` for `Error` and use `exp_ms.saturating_sub(now_epoch_ms) / MS_PER_DAY`.
- **Required Regression Test:** Feed a CNPG `Cluster` with `status.phase: "Cluster in unhealthy state"`, `readyInstances: 0`, `instances: 3` into `extract_operator_summary` and assert `health == HealthLevel::Error`.

---

### DOM-12 — End-to-End TLS Certificate Inspector & Sanitizer `CLV-353`/`354`/`355` Broken on Live Clusters Due to Stripped `Secret.data`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/projection.rs:285-297` (`build_thin_summary_json`)
  - `crates/clustivo-core/src/real_ops.rs:1472-1495` (`handle_inspect_tls_certs`)
  - `crates/clustivo-analysis/src/tls.rs:177-215, 463-487` (`inspect_tls_certs`, `extract_secret_cert_entries`)
  - `crates/clustivo-analysis/src/sanitizer.rs:1174-1203` (`TlsSecretExpiryRule`)

```rust
// crates/clustivo-k8s/src/projection.rs:285-296
if kind.group.is_empty() && kind.kind == "Secret" {
    if let Some(map) = data.as_object_mut() {
        if let Some(Value::Object(secret_data)) = map.remove("data") {
            let keys: Vec<Value> = secret_data.keys().cloned().map(Value::String).collect();
            map.insert("dataKeys".to_owned(), Value::Array(keys));
        }
        map.remove("stringData");
```

- **Concrete Failure Scenario:** On live clusters, `WatchManager` projects every `Secret` through `build_thin_summary_json`, which strips `.data` (including the public X.509 certificate `tls.crt`) to prevent caching private keys (`tls.key`) or credentials. However, `RealCoreBackend::handle_inspect_tls_certs` and `run_sanitizer_with_options` pass that stripped snapshot directly to `inspect_tls_certs` and `TlsSecretExpiryRule`, which both look for `summary_json["data"]["tls.crt"]`. Consequently, on **every live Kubernetes cluster**:
  1. Every non-cert-manager `kubernetes.io/tls` Secret (Ingress TLS secrets, webhook CA secrets, manual TLS certs) displays `TlsCertStatus::ParseError` (`"TLS Secret payload not loaded in snapshot"`).
  2. Sanitizer rules `CLV-353` (expired cert), `CLV-354` (expiring soon), and `CLV-355` (missing `tls.crt`/`tls.key`) silently fail to detect expired or incomplete TLS Secrets (`CLV-355` doesn't even check `dataKeys`!).
- **Recommended Fix:** During `project_secret` in `projection.rs`, keep `tls.key` and all non-certificate Secret values stripped, but either: (a) parse public X.509 certificate metadata (`tls.crt` / `ca.crt`—which are public certificates, never private keys) and populate `extra_columns["tls_not_after"]` or a dedicated non-secret `publicCerts` field in `summary_json`, and check `dataKeys` for `CLV-355`; or (b) in `handle_inspect_tls_certs`, fetch `tls.crt` on-demand for `kubernetes.io/tls` Secrets while dropping `tls.key` immediately.
- **Required Regression Test:** End-to-end test projecting a live `DynamicObject` `kubernetes.io/tls` Secret via `project_dynamic_object`, then passing the resulting `ClusterSnapshot` to `inspect_tls_certs` and `run_sanitizer`—asserting `tls.key` is absent from `summary_json`, while `subject`, `not_after_epoch_ms`, `TlsCertStatus`, and `CLV-353`/`CLV-354` are accurately reported.

---

### DOM-13 — `project_pod` Ignores `initContainerStatuses`/`initContainers`, Overwrites Worst Multi-Container Reason & `project_job` Misclassifies Retrying/Work-Queue Jobs

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-k8s/src/projection.rs:360-480, 593-615` (`project_pod`, `project_job`)

```rust
// crates/clustivo-k8s/src/projection.rs:413-460
let container_statuses = data.pointer("/status/containerStatuses").and_then(Value::as_array);
// <-- `/status/initContainerStatuses` and `/spec/initContainers` NEVER inspected!
...
if let Some(reason) = st.pointer("/state/waiting/reason")... {
    container_reason = Some(reason.to_owned()); // <-- blindly overwrites earlier CrashLoopBackOff with later PodInitializing!
}

// crates/clustivo-k8s/src/projection.rs:593-615
let completions = data.pointer("/spec/completions")...unwrap_or(1); // <-- wrong for work-queue Jobs!
if failed > 0 && succeeded < completions {
    record.status_phase = "Failed".to_owned(); // <-- marks retrying active Jobs as Failed!
    record.health = HealthLevel::Error;
}
```

- **Concrete Failure Scenario:**
  1. **Stuck init containers invisible:** A Pod stuck in `Init:CrashLoopBackOff` or `Init:ImagePullBackOff` with 40 restarts has its failure state in `/status/initContainerStatuses` while `/status/containerStatuses` is empty or `PodInitializing`. `project_pod` displays `Pending`, `0 restarts`, and `HealthLevel::Pending` instead of `Init:CrashLoopBackOff`, `40 restarts`, and `HealthLevel::Error`. Also, effective Pod resource requests omit `max(initContainers)` (and K8s 1.28+ native sidecar `initContainers` with `restartPolicy: Always`).
  2. **Multi-container status masking:** If container 0 is `CrashLoopBackOff` (`Error`) and container 1 is `ContainerCreating` (`Pending`), the loop overwrites `container_reason` with `ContainerCreating`, hiding the crash.
  3. **Retrying & work-queue Jobs:** A `batch/v1` Job with `backoffLimit: 6` that hits 1 transient failure while still running (`active: 1, failed: 1`) is falsely labeled `Failed` (`HealthLevel::Error`) instead of checking `status.conditions` (`type == "Failed" && status == "True"` or `type == "Complete" && status == "True"`). Parallel work-queue Jobs (`spec.completions` omitted) wrongly default to `completions = 1`.
- **Recommended Fix:** Inspect `initContainerStatuses` (prefixing failing states with `Init:` and accumulating init restart counts), pick the highest-priority `container_reason` using `pod_state_priority` rather than last-writer-wins, incorporate `initContainers` into effective Pod CPU/memory requests/limits, and determine Job status from `status.conditions` (`Complete` / `Failed` / `Suspended`) first before falling back to counts.
- **Required Regression Test:** Project (a) a Pod with failing `initContainerStatuses` (`CrashLoopBackOff`, `restartCount: 5`); (b) a 2-container Pod (`CrashLoopBackOff` + `ContainerCreating`); (c) an active retrying Job (`active: 1, failed: 1`, no `Failed` condition) and a `Complete` work-queue Job (`spec.completions: null, status.conditions: [{type: Complete, status: True}]`).

---

### DOM-14 — `ControlPlaneProber` Drops Real `/livez?verbose` & `/readyz?verbose` Failure Names Because K8s Returns HTTP 500

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-k8s/src/control_plane.rs:64-83` (`probe_health_endpoint`)

```rust
// crates/clustivo-k8s/src/control_plane.rs:64-83
async fn probe_health_endpoint(client: &Client, path: &str) -> (bool, Vec<String>) {
    let Ok(req) = Request::builder().method("GET").uri(path).body(Vec::new()) else { ... };
    match client.request_text(req).await {
        Ok(body) => {
            let fails = parse_verbose_health_failures(&body);
            let ok = fails.is_empty() && (body.contains(" ok") || body.trim().eq_ignore_ascii_case("ok"));
            (ok, fails)
        }
        Err(kube::Error::Api(status)) if status.code == 403 || status.code == 404 => (true, Vec::new()),
        Err(err) => (false, vec![err.to_string()]),
    }
}
```

- **Concrete Failure Scenario:** On a real Kubernetes API server, whenever any health check in `/livez?verbose` or `/readyz?verbose` fails (e.g., `[-]etcd failed`), kube-apiserver returns **HTTP 500 Internal Server Error** with a **plain-text body** containing the `[+]`/`[-]` check lines. Because `kube::Client::request_text` rejects all non-2xx HTTP responses with `Err(...)` (failing to parse plain text as a K8s JSON `Status`), `parse_verbose_health_failures(&body)` is **never reached when a check actually fails**! Operators see a raw kube/serde error string instead of `livez:etcd` or `readyz:informer-sync`. (Additionally, `evaluate_component_pods` at `control_plane.rs:150-163` matches `pod_name.contains("etcd")`, falsely matching auxiliary pods like `etcd-backup-cronjob-xyz`.)
- **Recommended Fix:** Use `client.send(req).await` (or read the raw `http::Response` status + body bytes directly) so HTTP 500 plain-text verbose bodies are passed to `parse_verbose_health_failures(&body)`, returning `(false, fails)` with the exact failing probe names while still treating HTTP 403/404 as hidden/non-fatal.
- **Required Regression Test:** `fakekube` test returning HTTP `500` with plain-text body `"[+]ping ok\n[-]etcd failed\nlivez check failed\n"` for `/livez?verbose`, asserting `livez_ok == false` and `failing_checks.contains(&"livez:etcd".to_owned())`.

---

### DOM-15 — `RbacEvaluator` Ignores `resourceNames` Restrictions, Misses `pods/*` Subresource Wildcards & Caches Transient Network Errors as All-Denied

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-k8s/src/rbac.rs:85-186, 342-354` (`evaluate_effective`, `rules_allow`)

```rust
// crates/clustivo-k8s/src/rbac.rs:342-353
pub fn rules_allow(rules: &[ResourceRule], verb: &str, group: &str, resource: &str) -> bool {
    rules.iter().any(|rule| {
        let verb_match = rule.verbs.iter().any(|v| v == "*" || v == verb);
        let group_match = rule.api_groups.as_ref().is_some_and(|g| g.iter().any(|x| x == "*" || x == group));
        let resource_match = rule.resources.as_ref().is_some_and(|r| r.iter().any(|x| x == "*" || x == resource));
        verb_match && group_match && resource_match
        // <-- ignores `rule.resource_names` AND misses `pods/*` wildcard subresources!
    })
}
```

- **Concrete Failure Scenario:**
  1. **False positive on `resourceNames`:** A least-privilege Role granting `get` on `secrets` restricted to `resourceNames: ["tls-cert-1"]` causes `rules_allow` to report `can_read_secrets = true` for the entire namespace.
  2. **False negative on `pods/*`:** A Role granting `resources: ["pods/*"]` legitimately authorizes `pods/exec` and `pods/portforward`, but `rules_allow` fails to match `"pods/*"` against `"pods/exec"`, hiding Exec and Port-Forward UI actions.
  3. **60-second lockout on transient API error:** In `evaluate_effective` (`rbac.rs:85-184`), every `check_access` call swallows errors via `.unwrap_or(false)`. A transient network timeout or 503 causes all checks to evaluate to `false` and caches that fabricated "all-denied" `RbacEffectiveSummary` for 60 seconds without returning an error.
  4. **Wrong namespace when `namespace: None`:** Line 106 substitutes `"default"`, wrongly reporting denied permissions for users who only have access in `team-a`.
- **Recommended Fix:** In `rules_allow`, reject rules with non-empty `rule.resource_names` when evaluating namespace-wide capability checks, and match wildcard subresources (`if let Some((parent, _)) = resource.split_once('/') { r == format!("{parent}/*") }`). In `evaluate_effective`, propagate transport/auth errors (or skip caching when any SSAR returned `Err`).
- **Required Regression Test:** Assert `rules_allow` returns `false` when `resource_names: Some(vec!["only-one"])`, returns `true` for `resources: ["pods/*"]` checked against `"pods/exec"`, and assert `evaluate_effective` does not cache an all-denied summary on HTTP 503.

---

### DOM-16 — Helm v4 (`v4.3.2`) CLI Incompatibilities & Fragile Output Parsing

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-helm/src/cli.rs:248-325, 943, 1004-1031, 1192-1255, 1342-1359`

```rust
// crates/clustivo-helm/src/cli.rs:1004-1014 (verified live against host `helm v4.3.2+g8346aaa`)
pub fn parse_cli_warnings(stderr: &str) -> Vec<String> {
    stderr.lines().map(str::trim).filter(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("warning") || lower.contains("warning:")
        // <-- Helm v4 emits `level=WARN msg="..."` (Go log/slog); ALL Helm v4 warnings are dropped!
    }).map(str::to_owned).collect()
}

// crates/clustivo-helm/src/cli.rs:1342-1359
if is_template || opts.dry_run {
    args.push("--dry-run".to_owned()); // <-- Helm v4 warns: deprecated, use `--dry-run=client`!
}
if opts.atomic {
    args.push("--atomic".to_owned());  // <-- Helm v4 warns: deprecated, use `--rollback-on-failure`!
}
```

- **Concrete Failure Scenario (Verified Live Against Host `helm v4.3.2+g8346aaa`):**
  1. **Helm v4 `slog` warnings dropped:** Running `helm template --dry-run` or `helm search repo` on Helm 4.3.2 emits `level=WARN msg="..."` on stderr; `parse_cli_warnings` ignores all of them.
  2. **Deprecated flags on Helm v4:** `append_chart_options` and `build_rollback_args` always emit bare `--dry-run` (triggering `level=WARN msg="--dry-run is deprecated and should be replaced with '--dry-run=client'"`) and `--atomic` (triggering `Flag --atomic has been deprecated, use --rollback-on-failure instead`).
  3. **Helm v3 empty `repo list` error & `null` JSON:** On Helm v3, `helm repo list -o json` with zero configured repos exits with code `1` (`Error: no repositories to show`), causing `repo_list()` to fail instead of returning `Ok(vec![])`. Similarly, JSON `null` from `repo list` or `search repo` fails `serde_json::from_str::<Vec<_>>`.
  4. **Helm v4 skew check bypassed:** `detect_version_skew` (`cli.rs:1244-1251`) only checks `local.major == 3`; on `helm v4.3.2` it unconditionally returns `VersionSkewLevel::Compatible` with `minor_delta: None` even against unsupported Kubernetes versions.
  5. **Fragile `show all` schema extraction:** `extract_schema_json_from_show_all` (`cli.rs:1016-1031`) splits on `\n---` and returns the first `{...}` block with `"properties"`, so a JSON example inside `README.md` hijacks schema extraction, while `\n---` inside a schema description breaks parsing.
- **Recommended Fix:** Update `parse_cli_warnings` to recognize `level=WARN` / `level=warn`; use `--dry-run=client` for `helm template` (supported on Helm 3.13+ and Helm 4) and detect Helm major version for `--rollback-on-failure` vs `--atomic`; treat Helm v3 `"no repositories to show"` stderr and `"null"` JSON as `Ok(vec![])`; implement Helm v4 version-skew bounds in `detect_version_skew`; and prefer `helm show schema` (or match the last YAML document / strict `$schema` section) instead of naive `\n---` + `find('{')` scanning.
- **Required Regression Test:** Unit tests for `parse_cli_warnings` with `level=WARN msg="..."`, `repo_list` with `"null"` and Helm v3 empty-repo stderr, `extract_schema_json_from_show_all` when `README.md` contains a `{ "properties": {} }` snippet before the real schema, and `detect_version_skew("helm", "v4.3.2+g8346aaa", "v1.20.0")`.

---

### DOM-17 — `capacity.rs` Unchecked `u64` Overflow Panics, First-Pod-Only Node CPU Rollup & `rightsizing.rs` Immutable `Job` Patch / First-PDB Short-Circuit

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-analysis/src/capacity.rs:127-130, 173-175, 344-350, 479-483`
  - `crates/clustivo-analysis/src/rightsizing.rs:169-203, 287-313`

```rust
// crates/clustivo-analysis/src/capacity.rs:127-130, 173-175
.or_else(|| cpu_use.map(|u| (u * 5 / 4).max(25)))            // <-- unchecked u64 mul!
.or_else(|| mem_use.map(|u| (u * 5 / 4).max(32 * 1024 * 1024)))
...
let suggested_mem = vpa_target_mem_bytes
    .unwrap_or((mu * 3 / 2).max(mem_lim + 64 * 1024 * 1024)) // <-- unchecked u64 mul & add!
    .max(mu * 5 / 4);
let suggested_mem_lim = (suggested_mem * 5 / 4).max(mem_lim + 64 * 1024 * 1024);

// crates/clustivo-analysis/src/capacity.rs:479-483
if node_row.cpu_usage_m.is_none()
    && let Some(u) = pod.cpu_usage_m
{
    node_row.cpu_usage_m = Some(u); // <-- ONLY takes Pod #1's CPU; Pods #2..N are ignored!
}
```

- **Concrete Failure Scenario:**
  1. **Overflow panics:** Large/corrupt metric values (`u > u64::MAX / 5` or `mem_lim > u64::MAX - 64 MiB`) panic in `compute_rightsizing_recommendations` (compare line 140 which used `saturating_mul`).
  2. **Severely understated node CPU usage:** When `NodeMetrics` are unavailable (`node.cpu_usage_m == None`) and only `PodMetrics` exist, `append_cluster_capacity` sets `node_row.cpu_usage_m = Some(pod1_cpu)` on the first pod and **never sums Pods #2..N**, causing a 50-pod node to display 1 pod's CPU and trigger false overprovisioned warnings.
  3. **Unscheduled pods silently dropped:** Pending pods are bucketed under `pods_by_node["unscheduled"]` (`capacity.rs:348`) and never emitted in `out` or rolled up into `cluster_row`.
  4. **Rightsizing runs on completed Jobs & emits immutable `Job` patches:** `compute_rightsizing_recommendations` emits Idle/MissingRequests cards for already-`Succeeded` Job pods, and `generate_rightsizing_patch_yaml` (`rightsizing.rs:169-203`) emits a `kind: Job` patch mutating `spec.template`, which Kubernetes always rejects with `422 Unprocessable Entity (spec.template is immutable)`.
  5. **PDB short-circuit:** `assess_workload_reliability` (`rightsizing.rs:312`) `break`s after the first matching PDB; if a second PDB blocks disruptions (`disruptionsAllowed == 0`), `pdb_blocks_disruption` is falsely `false`.
- **Recommended Fix:** Replace `*` / `+` with `saturating_mul` / `saturating_add` (or `u128` intermediate math); sum all pod usages into `node_row` when `node.cpu_usage_m` is initially `None` (track `let node_had_cpu = node.cpu_usage_m.is_some()` before the pod loop, and do the same for memory); emit an unscheduled group when `pods_by_node["unscheduled"]` is non-empty; skip `Succeeded`/`Failed` pods in rightsizing and avoid emitting invalid `Job` patches; inspect all matching PDBs without `break`ing early.
- **Required Regression Test:** Test rightsizing with `u64::MAX / 2` memory usage (no panic), node CPU/memory fallback summing 3 pods when `node.cpu_usage_m` is `None`, and a pod matched by 2 PDBs where the second has `disruptionsAllowed: 0`.

---

### DOM-18 — `PolicyRuleKind::CustomJsonPathEquals` Splits on Inner Filter `=`/`!=` and Silently Passes on Invalid JSONPath

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-analysis/src/policy.rs:584-625` (`evaluate_rule_on_record`)

```rust
// crates/clustivo-analysis/src/policy.rs:584-608
if let Some((path, forbidden)) = param.split_once("!=") {
    let Ok(hits) = eval_jsonpath(&doc, path.trim()) else {
        return; // <-- silent pass on parse error!
    };
    ...
} else if let Some((path, expected)) = param.split_once('=') {
    let Ok(hits) = eval_jsonpath(&doc, path.trim()) else {
        return; // <-- breaks on `$.spec.containers[?@.name=='app'].image=foo`!
    };
```

- **Concrete Failure Scenario:** Any custom policy rule whose RFC 9535 JSONPath includes a filter expression with `==` or `!=`—e.g. `$.spec.containers[?@.name=='app'].securityContext.privileged=false` or `$.spec.containers[?@.name!='istio-proxy'].image!=latest`—gets split at the **first** `=` or `!=` **inside the `[?...]` predicate**! `eval_jsonpath` fails with a syntax error on the truncated path `$.spec.containers[?@.name`, and `else { return; }` **silently marks every violating resource as compliant (0 violations)**!
- **Recommended Fix:** Parse the split delimiter outside `[...]` brackets and quoted strings (e.g., scanning bracket depth == 0 and matching the trailing top-level `!=` or `=`), and surface malformed rule syntax as an explicit warning/violation rather than silently returning compliant.
- **Required Regression Test:** Evaluate `CustomJsonPathEquals` with `"$.spec.containers[?@.name=='app'].securityContext.privileged=false"` against a Pod where `app` has `privileged: true` and assert a `PolicyViolation` is emitted.

---

### DOM-19 — CRD `additionalPrinterColumns` `eval_simple_jsonpath` Truncates `[*]` to First Element, Fails on Chained/Negative Indices, Ignores `type: date` & Lacks Depth Limit

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-k8s/src/projection.rs:94-101, 176-249` (`project_dynamic_object`, `eval_simple_jsonpath`, `split_jsonpath_segments`)

```rust
// crates/clustivo-k8s/src/projection.rs:193-213
if let Some((field, idx_part)) = segment.split_once('[') {
    ...
    if inner == "*" {
        current = current.as_array()?.first()?; // <-- drops elements 1..N!
    } else if let Ok(idx) = inner.parse::<usize>() {
        current = current.as_array()?.get(idx)?; // <-- fails on negative index `[-1]`!
    } else if let Some(filter) = inner.strip_prefix("?(@.") {
        ...
        eval_simple_jsonpath(item, lhs.trim()) // <-- unbounded recursion!
    }
}
```

- **Concrete Failure Scenario:** Real-world CRDs (cert-manager, Traefik, Crossplane, Prometheus Operator, ExternalSecrets, Argo CD) rely heavily on `additionalPrinterColumns`:
  1. `[*]` wildcards like `.spec.dnsNames[*]` or `.status.addresses[*].address` silently drop all values after index `0`.
  2. Chained brackets like `.status.conditions[?(@.type=='Ready')][0].status` fail because `split_once('[')` leaves `...][0`.
  3. Negative indices like `.status.history[-1].revision` return `None` because `"-1".parse::<usize>()` fails.
  4. Escaped dots like `.metadata.labels.app\.kubernetes\.io/name` are split into wrong segments.
  5. Columns with `column_type == "date"` (e.g., `Age: .metadata.creationTimestamp`) ignore `col.column_type` and render raw RFC3339 timestamps instead of relative ages.
  6. Deeply nested `?(@.` filters have no recursion depth guard.
- **Recommended Fix:** Reuse or align with a depth-bounded RFC 9535 JSONPath evaluator (supporting multi-match `[*]` joined by `","`, negative indexing, chained brackets, and escaped dots) and format `column_type == "date"` values as human-readable relative durations.
- **Required Regression Test:** Test `eval_simple_jsonpath` on `.spec.dnsNames[*]`, `.status.conditions[-1].type`, `.status.conditions[?(@.type=='Ready')][0].status`, and a deeply nested `?(@.` string verifying bounded exit without stack overflow.

---

### DOM-20 — `ColumnFilterExpr` Tokenizer Breaks Unquoted Image Tags (`image = nginx:1.25`), Recompiles Regex Per Row & Lacks Parenthesis Depth Limit

- **Severity:** `HIGH`
- **Location:** `crates/clustivo-types/src/filter.rs:146-160, 419-424, 722-734, 809-860`

```rust
// crates/clustivo-types/src/filter.rs:722-734
while i < bytes.len() {
    let c = bytes[i];
    if c.is_ascii_whitespace()
        || matches!(c, b'(' | b')' | b'=' | b'>' | b'<' | b'~' | b'&' | b'|')
        || (c == b'!' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'=' | b':' | b'~'))
        || (c == b':' && i > start) // <-- splits `ghcr.io/clustivo/api:v1.2.3` into Word + Op(Contains) + Word!
    {
        break;
    }
```

- **Concrete Failure Scenario:**
  1. **Unquoted image tags / IPv6 / timestamps fail to parse:** Typing `image = ghcr.io/clustivo/api:v1.2.3`, `image : nginx:1.25`, or `ip = fe80::1` splits at `:` into `Op(Contains)` followed by a stray word, returning `Err(FilterParseError::UnexpectedToken("Op(Contains)"))`!
  2. **Per-row regex recompilation:** `ColumnFilterExpr::eval_inner` and `eval_predicate` recompile `build_case_insensitive_regex(pattern)` for **every single row** evaluated; filtering a 10,000-pod cluster compiles the regex 10,000 times on every keystroke.
  3. **Parenthesis stack overflow:** `parse_atom` -> `parse_or` has no recursion depth cap (`"(".repeat(20_000)` crashes the process).
  4. **Silent wrong comparison on duration/quantity typos:** Typing `age > 1.5h` or `age > 2D` fails `parse_duration_secs` and silently falls back to lexicographical string comparison (`"30m" > "1.5h"` evaluates to `true`!).
  5. **Set-based `-l` selectors unsupported:** `-l 'env in (prod,staging)'` splits inside parentheses on `,` and misparses.
- **Recommended Fix:** Only emit `:` as `FilterOp::Contains` when it is NOT immediately after another `FilterToken::Op(_)` (so RHS values like `nginx:1.25` and `fe80::1` stay intact); add a `MAX_FILTER_DEPTH = 64` guard; cache compiled `Regex` (e.g. `Arc<Regex>` or `OnceLock`) inside a `CompiledFilter` wrapper; reject invalid durations/quantities on `age`/`cpu`/`memory` predicates instead of falling back to string comparison; and support `in`/`notin` in `eval_label_selector`.
- **Required Regression Test:** Parse and evaluate `image = ghcr.io/clustivo/api:v1.2.3`, `image : nginx:1.25`, `"(".repeat(500)` (must return `Err`), and `age > 2D`.

---

## MEDIUM Findings

### DOM-21 — Unchecked `i64` Timestamp Subtraction & `.abs()` Overflow Panics Across Analysis Modules

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-analysis/src/triage.rs:288` (`(now_epoch_ms - record.created_at_epoch_ms).max(60_000)`)
  - `crates/clustivo-analysis/src/timeline.rs:202, 251, 268` (`(entry.timestamp_epoch_ms - prev.timestamp_epoch_ms).abs()`)
  - `crates/clustivo-analysis/src/tls.rs:72, 375` (`(self.not_after_epoch_ms - now_epoch_ms) / MS_PER_DAY`)
  - `crates/clustivo-analysis/src/sanitizer.rs:1205, 1212` (`(exp_ms - ctx.now_epoch_ms) / MS_PER_DAY` + `remaining_days.abs()`)
  - `crates/clustivo-analysis/src/operators.rs:410` (`(exp_ms - now_epoch_ms) / MS_PER_DAY`)

- **Concrete Failure Scenario:** Extreme negative or future timestamps (e.g., `i64::MIN` / `i64::MAX`, negative clock skew, or crafted ASN.1 `GeneralizedTime` `"99991231235959Z"` / `"00000101000000Z"`) overflow unchecked `i64` subtraction or `.abs()` (`i64::MIN.abs()` panics in debug and wraps in release).
- **Recommended Fix:** Replace all raw `a - b` with `a.saturating_sub(b)` and use `a.abs_diff(b)` (or `unsigned_abs()`) instead of `(a - b).abs()`.
- **Required Regression Test:** Pass `now_epoch_ms = i64::MAX` / `i64::MIN` and extreme `created_at_epoch_ms` / `not_after_epoch_ms` into `restart_anomaly_score`, `compact_timeline_entries`, `correlate_timeline`, `ParsedX509Certificate::days_remaining`, and `TlsSecretExpiryRule` asserting zero panics.

---

### DOM-22 — `Quantity` `16Ei` Overflow Bypass (`u64::MAX as f64 == 2^64`), `f64` Precision Loss & Missing `Ei` Binary Formatting

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-types/src/quantity.rs:85-105, 200-222` (`MemoryBytes::format_binary`, `Quantity::to_cpu_millicores`, `Quantity::to_memory_bytes`)

```rust
// crates/clustivo-types/src/quantity.rs:212-222
let bytes = self.raw_value.round();
if !bytes.is_finite() || bytes > u64::MAX as f64 { // <-- u64::MAX as f64 rounds UP to 2^64 (16Ei)!
    return Err(QuantityParseError::Overflow(self.raw_value.to_string()));
}
Ok(MemoryBytes(bytes as u64)) // <-- "16Ei" silently saturates to u64::MAX instead of Err(Overflow)!
```

- **Concrete Failure Scenario:** In IEEE-754 `f64`, `u64::MAX as f64` rounds up to exactly `2^64` (`18446744073709551616.0`). Therefore `"16Ei"` (`16 * 2^60 = 2^64`) evaluates `bytes > u64::MAX as f64` as `false` and silently saturates to `u64::MAX` (`2^64 - 1`) instead of returning `QuantityParseError::Overflow`. Additionally, `MemoryBytes::format_binary` omits `Ei` (`1024^6`) so `2Ei` formats as `2048Pi`, and values exceeding `2^53` bytes lose integer precision via `f64`.
- **Recommended Fix:** Check `bytes >= 18_446_744_073_709_551_616.0` (`2.0_f64.powi(64)`, i.e. `>=` rather than `>`) in both `to_memory_bytes` and `to_cpu_millicores`, add `(1024_u64.pow(6), "Ei")` to `MemoryBytes::format_binary`, and consider exact `u128` integer scaling for integer-with-suffix quantities.
- **Required Regression Test:** Assert `MemoryBytes::parse_k8s("16Ei")` and `CpuMillicores::parse_k8s("16Ei")` return `Err(QuantityParseError::Overflow(_))`, and `MemoryBytes(1024_u64.pow(6)).format_binary() == "1Ei"`.

---

### DOM-23 — Helm v3 Decoder Rejects Uncompressed Releases & Fails on Explicit JSON `null` Fields

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-helm/src/decoder.rs:21-30, 146-188, 395-438` (`parse_helm_storage_name`, `decode_single_b64_gzip_json`, `RawHelmRelease`)

```rust
// crates/clustivo-helm/src/decoder.rs:146-155
fn decode_single_b64_gzip_json(...) -> Result<HelmReleaseDetail, AppError> {
    let gz_bytes = decode_base64_trimmed(b64_bytes, "release base64")?;
    let json_bytes = inflate_gzip_bounded(&gz_bytes, max_bytes)?; // <-- fails if not gzip-compressed!
    parse_helm_release_json(cluster_id, &json_bytes, driver)
}

// crates/clustivo-helm/src/decoder.rs:429-437
struct RawHelmHook {
    ...
    #[serde(default)]
    events: Vec<String>, // <-- fails on `"events": null`! Same for manifest/notes/appVersion: null!
}
```

- **Concrete Failure Scenario:**
  1. Upstream Helm v3 (`pkg/storage/driver/util.go`) checks the 3-byte gzip magic prefix `[0x1f, 0x8b, 0x08]` and parses the payload directly as raw JSON when uncompressed (common in older Helm 3.0/3.1 releases and custom storage drivers). `clustivo-helm` unconditionally calls `GzDecoder`, failing to decode valid uncompressed releases.
  2. `#[serde(default)]` handles *omitted* keys but fails deserialization when Go/Helm serializes explicit `null` for `manifest`, `notes`, `description`, `appVersion`, or `hooks[].events`.
  3. `parse_helm_storage_name("sh.helm.release.v1.app.v+1")` accepts `+1` and `v0`.
- **Recommended Fix:** Check `gz_bytes.starts_with(&[0x1f, 0x8b, 0x08])` before calling `inflate_gzip_bounded` (enforcing `gz_bytes.len() as u64 <= max_bytes` for uncompressed JSON); use custom `deserialize_null_default` on `String`/`Vec<String>` fields in `RawHelm*` structs; and require `rev_str.bytes().all(|b| b.is_ascii_digit()) && revision >= 1` in `parse_helm_storage_name`.
- **Required Regression Test:** Decode (a) an uncompressed base64 JSON Helm v3 release, (b) a release JSON containing `"manifest": null`, `"notes": null`, `"appVersion": null`, and `"hooks": [{"name": "h", "events": null}]`, and assert `parse_helm_storage_name("sh.helm.release.v1.app.v+1").is_none()`.

---

### DOM-24 — GitOps Parsers Miss Flux `HelmRelease` v2 `spec.chartRef`, Argo CD Multi-Source Revisions, & Split Flux Inventory `_` Names

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-helm/src/gitops.rs:84-114, 240-266, 828-846`

- **Concrete Failure Scenario:**
  1. **Flux `HelmRelease` v2 (`helm.toolkit.fluxcd.io/v2`):** Flux v2.3+ recommends `spec.chartRef: { kind: "OCIRepository" | "HelmChart", name: "...", namespace: "..." }` instead of `spec.chart.spec.*`. `parse_flux_helm_release` only inspects `/spec/chart/spec/*`, displaying empty `source_url` and `target_revision`.
  2. **Argo CD Multi-Source Applications (`spec.sources[]`):** `parse_argocd_application` reads `source_url` from `/spec/sources/0/repoURL` but omits `/status/sync/revisions/0` and `/spec/sources/0/targetRevision`, leaving `revision` and `target_revision` blank on every multi-source Argo CD app. Additionally, `suspended` checks `automated == null && phase == "Terminated"` instead of Argo CD's `spec.syncPolicy.automated.enabled == false` (Argo CD 2.13+).
  3. **Flux inventory `_` in resource name:** `parse_flux_inventory` uses `id.splitn(4, '_')` on `<namespace>_<name>_<group>_<kind>`. Any resource whose name contains `_` splits `name` into `(name_part1, name_part2)` and corrupts `group` and `kind`.
- **Recommended Fix:** Add fallback to `/spec/chartRef/kind` + `/spec/chartRef/name` in `parse_flux_helm_release`; add `/status/sync/revisions/0` and `/spec/sources/0/targetRevision` fallbacks in `parse_argocd_application`; and parse Flux inventory IDs by stripping `namespace` at the first `_` and `(group, kind)` from the last two `_` via `rsplit_once('_')`.
- **Required Regression Test:** Parse a Flux v2 `HelmRelease` with `spec.chartRef`, an Argo CD multi-source `Application` with `status.sync.revisions`, and a Flux inventory entry `"default_my_role_rbac.authorization.k8s.io_Role"`.

---

### DOM-25 — Local Drift Engine Keyed by Full `apiVersion`, Drops Live `List` Kinds, Corrupts Cluster-Scoped CRDs with Fake Namespace & False-Drifts Headless Services

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-helm/src/local_drift.rs:58-79, 251-262, 369-374, 416-455`

- **Concrete Failure Scenario:**
  1. **API version migration split:** `DriftKey` includes the full `api_version` instead of API `group`. A local manifest using `autoscaling/v2beta2` or `cert-manager.io/v1beta1` compared against the live cluster's preferred `autoscaling/v2` or `cert-manager.io/v1` fails to match and reports TWO erroneous entries (`LocalOnly` + `ClusterOnly`) instead of `Drifted`.
  2. **Unexpanded `live_manifests` `List`:** `parse_yaml_documents` expands `kind: List` for local YAML, but the `live_manifests` loop never expands `kind: List` payloads.
  3. **Cluster-scoped CRDs stamped with fake namespace:** `CLUSTER_SCOPED_KINDS` hardcodes only 20 kinds (omitting `GatewayClass`, `VolumeAttachment`, `CSIDriver`, `CSINode`, `DeviceClass`, `ResourceSlice`, `CertificateSigningRequest`, `VolumeSnapshotClass`, `FlowSchema`, `PriorityLevelConfiguration`, and arbitrary cluster-scoped CRDs). `apply_effective_namespace` injects `metadata.namespace: "<default_namespace>"` into their rendered `local_yaml`, breaking `kubectl apply` / SSA.
  4. **Headless Service false drift:** `local_drift.rs:369-374` preserves `spec.clusterIPs` on headless Services (`clusterIP: None`), whereas Kubernetes apiserver automatically defaults `spec.clusterIPs: ["None"]` on live headless Services—causing every headless Service to report false `Drifted` (compare `codec.rs:186` which always strips `spec.clusterIPs`).
- **Recommended Fix:** Key `DriftKey` by `(api_group, kind, namespace, name)` (keeping `api_version` on `LocalDriftEntry` for display/diff); expand `kind: List` inside `live_manifests`; expand `CLUSTER_SCOPED_KINDS` and avoid stamping `metadata.namespace` when the live object itself has no namespace; always remove `spec.clusterIPs` on Services (preserving only `spec.clusterIP: "None"`).
- **Required Regression Test:** Drift tests covering `autoscaling/v2beta2` vs `autoscaling/v2`, live `kind: List`, a cluster-scoped `GatewayClass` / custom CRD with `default_namespace = Some("prod")`, and a headless Service (`clusterIP: None` local vs `clusterIP: None, clusterIPs: ["None"]` live -> `InSync`).

---

### DOM-26 — `apply_yaml`, `trigger_cronjob` & `delete_resource(force=true)` K8s Edge Cases

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-k8s/src/mutations.rs:146-197, 467-498, 1040-1056, 1596-1620`

- **Concrete Failure Scenario:**
  1. **`apply_yaml` cluster-scoped fallback & `List` kinds:** `resolve_manifest_api_resource` (`mutations.rs:1605-1618`) hardcodes only 10 cluster-scoped kinds when discovery is cold (missing `ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`, `ValidatingAdmissionPolicy`, `RuntimeClass`, `VolumeAttachment`, `CSIDriver`, `DeviceClass`, `ResourceSlice`, `APIService`, `CertificateSigningRequest`, etc.), routing them to `/namespaces/default/...` (`404`). Also `apply_yaml` rejects `kind: List` documents (`manifest is missing metadata.name`) instead of unpacking `items`.
  2. **`trigger_cronjob` RFC 1123 & synthetic UID:** If a CronJob name contains a dot and truncation at 45 chars lands on `.` (e.g., `...cronjob.`), `trim_end_matches('-')` leaves a trailing `.` producing `...cronjob.-manual-123456` (invalid RFC 1123 DNS subdomain!). Also, if `cj.metadata.uid` is absent, falling back to `key.uid` inserts Clustivo's synthetic UID into `ownerReferences`, risking immediate Kubernetes GC deletion of the Job.
  3. **`delete_resource(force=true)` propagation contradiction:** `DeleteParams::foreground().grace_period(0)` combines `propagationPolicy: Foreground` (which adds the `foregroundDeletion` finalizer) with `gracePeriodSeconds: 0`, contradicting `kubectl delete --force --grace-period=0` and causing stuck pods to hang.
- **Recommended Fix:** Expand the cluster-scoped fallback table and unpack `kind: List` in `apply_yaml`; in `trigger_cronjob`, strip trailing `['-', '.']`, ensure non-empty alphanumeric prefix, use a monotonic/random suffix to avoid same-ms collisions, and omit `ownerReferences` when `cj.metadata.uid` is `None`; in `delete_resource`, use `DeleteParams::background().grace_period(0)` (or default propagation) when `force == true`.
- **Required Regression Test:** Unit tests for `trigger_cronjob` with a 52-char dotted CronJob name (`"a".repeat(44) + ".backup"`) asserting valid RFC 1123 name <= 63 chars, `apply_yaml` unpacking a `v1/List`, and `resolve_manifest_api_resource` returning `namespaced == false` for `ValidatingWebhookConfiguration` and `RuntimeClass`.

---

### DOM-27 — `DiscoveryCache` Drops Non-Preferred CRD Versions & Fetches Unpaginated Full CRD Schemas

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-k8s/src/discovery.rs:84-106, 162-177, 285-296`

- **Concrete Failure Scenario:**
  1. `DiscoveryCache::refresh` iterates only `group.recommended_resources()`, discarding served non-preferred versions of multi-version CRDs and built-in groups. When `apply_yaml` calls `resolve_api_version_kind("cert-manager.io/v1beta1", "Certificate")`, it falls back to `(group, kind)` and silently patches against the `v1` endpoint with a `v1beta1` payload!
  2. `fetch_crd_printer_columns` calls unpaginated `api.list(&ListParams::default())` on `CustomResourceDefinition`s synchronously during every cluster connect/refresh. On Crossplane/Istio/kube-prometheus clusters with 150–300 CRDs containing full OpenAPI v3 schemas, this single call downloads 20–50 MiB of JSON and stalls cluster connect.
- **Recommended Fix:** Index all served versions (`group.versions_and_resources()`) alongside the recommended/preferred version marker so `resolve_api_version_kind` preserves the manifest's exact `apiVersion` when served; paginate CRD listing (`limit(50)`) or fetch CRD printer columns asynchronously in the background after connect.
- **Required Regression Test:** Register a multi-version CRD (`v1` + `v1beta1`) and assert `resolve_api_version_kind("example.io/v1beta1", "Widget")` returns `api_resource.version == "v1beta1"`.

---

### DOM-28 — `who_can` Attributes `cluster-admin` to Unrelated Bindings & Ignores `resourceNames`; Sanitizer Flags `optional: true` Refs & Built-In ClusterRoles

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-analysis/src/rbac.rs:78, 172-182` (`build_rbac_subject_tree`, `who_can`)
  - `crates/clustivo-analysis/src/sanitizer.rs:236-290, 888-899, 1449-1467` (`collect_pod_spec_refs`, `BrokenRefsRule`, `RbacRule`)

- **Concrete Failure Scenario:**
  1. In `rbac::who_can`, `let rule_matches = subj.has_cluster_admin || ...` checks the **subject-level** boolean inside the per-binding loop. If `alice` holds `ClusterRoleBinding/cluster-admin` plus a read-only `RoleBinding/dev-viewer`, `who_can("delete", "secrets", Some("dev"))` falsely attributes the permission to `via_binding: "dev-viewer", via_role: "Role/viewer"`. `who_can` also ignores `resource_names` restrictions and `pods/*` subresource wildcards.
  2. In `sanitizer.rs`, `collect_pod_spec_refs` ignores `optional: true` on ConfigMap/Secret volumes, `envFrom`, and `valueFrom.*KeyRef`, emitting false `Error` `CLV-115` findings for intentionally optional configs.
  3. In `RbacRule` (`sanitizer.rs:1449-1467`), if `ctx.roles` is non-empty (partial RBAC where namespace `Role`s were listed but cluster-wide `ClusterRole`s were forbidden), any `RoleBinding` referencing built-in `ClusterRole`s (`edit`, `view`, `admin`, `cluster-admin`) triggers a false `Error` `CLV-504` ("Binding references missing ClusterRole").
- **Recommended Fix:** In `who_can`, check per-binding `b.role_name == "cluster-admin" && b.binding_namespace.is_none()` instead of `subj.has_cluster_admin`, respect `r.resource_names.is_empty()`, and match `<parent>/*` subresource wildcards. In `sanitizer.rs`, skip `optional: true` refs in `BrokenRefsRule` (while still collecting them for unused-resource detection), and gate `ClusterRole` `CLV-504` checks on `!ctx.cluster_roles.is_empty()`.
- **Required Regression Test:** Assert `who_can` attributes `cluster-admin` only to the `cluster-admin` binding; assert `optional: true` ConfigMap/Secret refs emit zero `CLV-115` errors; assert `RoleBinding -> ClusterRole/view` with empty `ctx.cluster_roles` emits zero `CLV-504` errors.

---

### DOM-29 — `snapshot_diff.rs` Drops API Group (Gateway Collision), Leaks `last-applied-configuration` on Secrets & Unescaped `\r`; `xray.rs` Drops Pure Cycles & Inverts Health Rank

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-analysis/src/snapshot_diff.rs:103-130, 144-160, 286-297`
  - `crates/clustivo-analysis/src/xray.rs:125-133, 185-196`

- **Concrete Failure Scenario:**
  1. `snapshot_diff::index_canonical_resources` keys resources by `format!("{}/{}/{}", kind, ns, name)`, omitting `api_group`. Clusters running both Istio (`networking.istio.io/Gateway`) and Gateway API (`gateway.networking.k8s.io/Gateway`) with the same name in a namespace silently overwrite one object in the diff!
  2. `strip_volatile_json` redacts Secret `data`/`stringData` but omits `kubectl.kubernetes.io/last-applied-configuration` from `VOLATILE_ANNOTATIONS` and Secret redaction, leaking raw base64 secret values if called on unstripped Secret JSON.
  3. `yaml_scalar_str` checks for `\r` in `.contains(...)` but fails to replace `\r` with `\\r`, emitting raw carriage returns inside double-quoted YAML strings, and checks booleans case-sensitively (missing YAML 1.1 `True`/`FALSE`/`Null`).
  4. `xray::build_xray_tree` filters roots by `!has_parent.contains(*id)`; a pure 2-node `ownerReferences` cycle (`A -> B -> A`) has both nodes in `has_parent`, causing the entire cyclic component to vanish silently when `root` is `None`. Also `xray::worst_health` ranks `Pending (3) > Warning (2)`, inverted relative to `projection.rs` and `operators.rs` (`Warning (3) > Pending (2)`).
- **Recommended Fix:** Include `rec.key.kind.group` in `snapshot_diff`'s canonical ref; strip `kubectl.kubernetes.io/last-applied-configuration` in `VOLATILE_ANNOTATIONS`; escape `\r` as `\\r` and check YAML boolean keywords case-insensitively. In `xray.rs`, emit deterministic fallback roots for any unvisited nodes remaining in cyclic components and align `worst_health` rank to `Error(4) > Warning(3) > Pending(2) > Unknown(1) > Healthy(0)`.
- **Required Regression Test:** Diff snapshots containing both `networking.istio.io/v1beta1` `Gateway` and `gateway.networking.k8s.io/v1` `Gateway` with the same name; test `strip_volatile_json` redacts `last-applied-configuration` on Secrets; test `build_xray_tree` on an `A <-> B` `ownerReferences` cycle returns a non-empty tree without looping.

---

### DOM-30 — `LogEngine::merged_lines` Misorders Variable-Precision RFC3339Nano Timestamps & Omits Regex Size Limits

- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-terminal/src/logs.rs:260-314, 582-593` (`merged_lines`, `filter`, `normalize_optional_pattern`)

```rust
// crates/clustivo-terminal/src/logs.rs:267-271
lines.sort_by(|a, b| {
    (a.timestamp_rfc3339.as_deref(), a.seq).cmp(&(b.timestamp_rfc3339.as_deref(), b.seq))
});
```

- **Concrete Failure Scenario:**
  1. Kubernetes log timestamps use RFC3339Nano, where whole-second lines omit fractional digits (`"2026-01-01T00:00:01Z"`) while sub-second lines include them (`"2026-01-01T00:00:01.100Z"`). Because ASCII `'Z'` (`0x5A`) > `'.'` (`0x2E`), lexicographical string sorting places `00:00:01Z` **after** `00:00:01.100Z`! Mixed timezone offsets (`+02:00` vs `Z`) also sort out of chronological order.
  2. `LogEngine::filter` and `normalize_optional_pattern` construct `RegexBuilder` without `.size_limit(1 << 20)` (unlike `filter.rs:229`), allowing large NFA/DFA allocations on crafted user patterns.
- **Recommended Fix:** Sort `merged_lines` by `(a.timestamp_rfc3339.as_deref().and_then(parse_rfc3339_epoch_ns), a.timestamp_rfc3339.as_deref(), a.seq)` (parsing nanoseconds cleanly, or epoch ms + fractional nanos) and apply `.size_limit(1 << 20)` to all `RegexBuilder` calls in `logs.rs`.
- **Required Regression Test:** Ingest `"2026-01-01T00:00:01Z"` and `"2026-01-01T00:00:01.100Z"` (plus `+01:00` offset) into `LogEngine` and assert `merged_lines` orders `00:00:01Z` strictly before `00:00:01.100Z`.

---

## LOW Findings

### DOM-31 — `triage_pod_with_events` Permanently Flags Healthy Running Pods as `OOMKilled` / `UnknownFailure` from Stale `lastState`

- **Severity:** `LOW`
- **Location:** `crates/clustivo-analysis/src/triage.rs:125-139, 360-380, 441-458` (`classify_pod_state`, `triage_pod_with_events`)

- **Concrete Failure Scenario:** In Kubernetes, `status.containerStatuses[].lastState.terminated` persists for the entire lifetime of a Pod after a single historical restart. Both `classify_pod_state` (via `(!ready || restarts > 0)`) and `triage_pod_with_events` (unconditionally falling back to `lastState.terminated`) report a **currently healthy, `Running`, `Ready` Pod** that OOMKilled or received SIGTERM (`143`) weeks ago as actively failing (`OOMKilled` / `UnknownFailure`).
- **Recommended Fix:** Only promote `lastState.terminated` to an active error state when the container is currently `!ready`, currently waiting (`CrashLoopBackOff`/etc.), or terminated; when the container is `state.running` and `ready == true`, return `Running` (`Healthy`) or surface prior OOM only as an informational note.
- **Required Regression Test:** Construct a Pod with `state: { running: {} }`, `ready: true`, `restartCount: 1`, `lastState: { terminated: { reason: "OOMKilled", exitCode: 137 } }` and assert `classify_pod_state` returns `("Running", HealthLevel::Healthy)`.

---

### DOM-32 — X.509 ASN.1 Time Parser Missing Field/Range Validation & `BMPString` UTF-16BE Mangling

- **Severity:** `LOW`
- **Locations:**
  - `crates/clustivo-analysis/src/helpers.rs:305-336, 483-507` (`parse_rfc3339_epoch_ms`, `parse_asn1_time_ms`)
  - `crates/clustivo-analysis/src/tls.rs:647-686` (`parse_x509_name`)

- **Concrete Failure Scenario:**
  1. `parse_asn1_time_ms` never validates `1..=12` for month, `1..=31` for day, `0..=23` for hour, `0..=59` for minute, `0..=60` for second, or trailing `Z`, and accepts negative numbers like `"-1"` in `s.get(0..2)`. Similarly `helpers::parse_rfc3339_epoch_ms` omits `hour >= 0` and `tz_offset` bounds.
  2. `parse_x509_name` decodes all X.500 DN attribute values with `String::from_utf8_lossy(val_bytes)`, mangling `BMPString` (tag `0x1E`, UTF-16BE) Subject/Issuer names emitted by Windows AD CS enterprise CAs into null-interleaved garbage.
- **Recommended Fix:** Validate all numeric ranges and `s.is_ascii()` + trailing `'Z'` (or `±HHMM`) in `parse_asn1_time_ms` and `helpers::parse_rfc3339_epoch_ms`; inspect the ASN.1 string tag in `parse_x509_name` and decode `0x1E` (`BMPString`) as big-endian UTF-16.
- **Required Regression Test:** Assert `parse_asn1_time_ms(0x17, "999999999999Z")` and `parse_asn1_time_ms(0x17, "-10101000000Z")` return `None`; decode a DER DN containing a `0x1E` `BMPString` `CN=corp-ca` and assert clean `"CN=corp-ca"`.

---

### DOM-33 — Minor Metadata Mismatches & Edge Cases (`upgrade.rs`, `local_dev.rs`, `webhooks.rs`, `openapi.rs`, `metrics.rs`)

- **Severity:** `LOW`
- **Locations:**
  - `crates/clustivo-analysis/src/upgrade.rs:480-482` & `crates/clustivo-analysis/src/local_dev.rs:37` (look up lowercase `node.extra_columns.get("version")`, whereas `projection.rs:527` inserts capitalized `"Version"`).
  - `crates/clustivo-analysis/src/webhooks.rs:593-625` (`excludes_kube_system` only checks `kubernetes.io/metadata.name` and `name`, emitting false `kube-system` interception warnings on webhooks scoped to opt-in labels like `matchLabels: { "istio-injection": "enabled" }`).
  - `crates/clustivo-k8s/src/openapi.rs:437-458` (`build_field_doc` array branch recurses into `items` without checking `depth >= MAX_SCHEMA_RECURSION_DEPTH`, and v2 suffix fallback can collide across API groups sharing a `Kind`).
  - `crates/clustivo-k8s/src/metrics.rs:1915-1934` (`parse_prometheus_response` handles `"matrix"` and `"vector"` but returns an empty `Vec` for valid `resultType: "scalar"` PromQL responses).
- **Recommended Fix:** Check both `"Version"` and `"version"` in `upgrade.rs`/`local_dev.rs`; treat non-empty `namespaceSelector.matchLabels` on custom opt-in keys as excluding `kube-system` unless the value matches known `kube-system` labels; enforce `depth < MAX_SCHEMA_RECURSION_DEPTH` in `openapi.rs` `build_field_doc`; handle `"scalar"` in `parse_prometheus_response`.
- **Required Regression Test:** Targeted unit tests for each of the four edge cases.

---

### DOM-34 — Pre-Existing `typos` Lint Hits in Round 1 & Round 2 Audit Docs (Cleanup Inventory for Round 3 Fixer)

- **Severity:** `LOW`
- **Locations:**
  - `docs/audits/code-review-round-1.md:962, 963, 967, 968, 973, 974, 975, 976` — 12 `typos` errors caused by quoting the two 2-letter uppercase tokens inside the base64 PEM snippet and its diagnostic commentary (at columns 52 & 68 on line 962, cols 48 & 64 on line 963, cols 11 & 57 on line 967, cols 24 & 72 on line 968, and col 11 on lines 973–976).
  - `docs/audits/code-review-round-2.md:26` (column 202) — 1 `typos` error on the hyphenated lock-order phrase `"AB-... cycles"` (replace with `"lock-inversion cycles"` or `"ABBA"`).
- **Recommended Fix:** Reword line 26 of `docs/audits/code-review-round-2.md` (use `"lock-inversion cycles"`), and redact/reformat the raw base64 diagnostic block on lines 962–976 of `docs/audits/code-review-round-1.md` (or add `docs/audits/` / the specific false-positive patterns to `_typos.toml` if intended to stay verbatim) so `typos` exits 0 across the entire repository.
- **Required Verification:** Run `typos` across the repository and confirm zero errors.
