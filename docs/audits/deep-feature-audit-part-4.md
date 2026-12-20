# Deep Feature Correctness, Completeness & Upgrade Audit — Part 4 (Pillars 16–20: `F-16.1`–`F-20.8`)

> **Audited Commit (`HEAD`):** `2dfdb52` (`feat(f20-analysis): implement pure-Rust blame, 25-kind orphans, policy reports, attack paths, sidecar/resize, waterfall, incidents, df-pv & global search`)
> **Audit Scope:** Every individual feature across Pillars 16–20 (`F-16.1`–`F-16.5`, `F-17.1`–`F-17.7`, `F-18.1`–`F-18.6`, `F-19.1`–`F-19.6`, `F-20.1`–`F-20.8` — **32 distinct features**: 5 + 7 + 6 + 6 + 8; note that zero features were skipped or grouped).
> **Methodology:** Read-only line-by-line inspection across `clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, `clustivo-gui`, `crates/clustivo-gui/wix/main.wxs`, and `.github/workflows/{ci,release}.yml`, cross-referenced against [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md), [research-broomie-error-logs.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-error-logs.md), [research-broomie-daemon.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-daemon.md), and [spec-f20-p0.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/spec-f20-p0.md).
> **Working Tree Note:** Uncommitted `daemon-core` changes in `crates/clustivo-core/src/daemon/` were present in the workspace during inspection; all verdicts below reflect committed `HEAD 2dfdb52` strictly.

---

## Executive Summary

### Pillar Status Matrix (`HEAD 2dfdb52`)

| Pillar | Feature Range | Total | `COMPLETE & VERIFIED` | `WORKS WITH GAPS / BUGS` | `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)` | Concrete Bugs / Gaps Found |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **16 — Accessibility, Themes, i18n, Export & Supply-Chain** | `F-16.1`–`F-16.5` | 5 | 0 | 5 | 0 | 12 |
| **17 — Cross-Platform Fail-Closed Auto-Updater** | `F-17.1`–`F-17.7` | 7 | 3 | 4 | 0 | 8 |
| **18 — Application Error Logging & Diagnostics** | `F-18.1`–`F-18.6` | 6 | 2 | 4 | 0 | 7 |
| **19 — Cross-Platform User-Space Daemon** | `F-19.1`–`F-19.6` | 6 | 0 | 1 (`F-19.1` L0.5 landed) | 5 | 5 |
| **20 — Global P0 Expansion (`v0.1.0`)** | `F-20.1`–`F-20.8` | 8 | 0 | 0 | 8 (L0/L0.5/L1/L2.5 landed) | 28 |
| **Total (Pillars 16–20)** | **`F-16.1`–`F-20.8`** | **32** | **5** | **14** | **13** | **60** |

### Highest-Severity Pre-Release Bugs Caught (Fix Before `v0.1.0` Tag)

1. **`F-17.3` / `F-17.4` (`crates/clustivo-core/src/updater.rs:1548-1607` + `trampoline.rs:344`):** `StandaloneBinary` self-update stores the **archive's** (`.tar.xz`/`.zip`) SHA-256 in `UpdateHandoffManifest.sha256_verified`, then `trampoline.rs` verifies the **extracted executable's** SHA-256 against it — guaranteeing 100% pre-swap failure for every `StandaloneBinary` archive self-update.
2. **`F-17.4` (`crates/clustivo-core/src/updater.rs:1572-1582` + `trampoline.rs:956-973`):** Two OS-specific trampoline bugs: (a) Windows MSI trampoline runs from live `C:\Program Files\Clustivo\bin\clustivo.exe`, locking the very file `msiexec.exe` must overwrite; (b) macOS `.app` relaunch via `/usr/bin/open -n` exits `0` immediately, neutralizing the 3-second crash-rollback watchdog.
3. **`F-20.2` (`crates/clustivo-analysis/src/orphans.rs:514-516`):** Flags every `CustomResourceDefinition` with 0 loaded instances in a partial `ClusterSnapshot` as an orphan eligible for deletion — severe false-positive data-loss hazard if a user sweeps CRDs without loading every CR kind first.
4. **`F-20.5` (`crates/clustivo-k8s/src/mutations.rs:942` & `1215-1225`):** (a) `update_pvc_volume_attributes_class` validates `volumeAttributesClassName` with `validate_rfc1123_dns_label` instead of `validate_rfc1123_dns_subdomain`, rejecting dotted/long VAC names; (b) `is_pod_resize_unsupported_message` matches `"immutable"` and `"pod updates may not change"`, misclassifying real K8s 1.35 `422` validation errors as `supported: false`.
5. **`F-20.6` (`crates/clustivo-analysis/src/startup_waterfall.rs:394` & `incidents.rs:509-520`):** Both functions read only `core/v1` `involvedObject` and ignore `events.k8s.io/v1` `regarding` (and `series.lastObservedTime`), causing cross-pod event leakage in waterfalls and broken topology correlation for all `events.k8s.io/v1` Warning events.
6. **`F-20.8` (`crates/clustivo-analysis/src/sweep.rs:1460-1482` vs `clustivo-types/src/filter.rs:455-505`):** `is_known_filter_column` returns `true` for `image`/`labels`/`annotations` (unsupported bare columns in `ColumnFilterExpr`) and `false` for `label.<key>`/`annotation.<key>` (supported prefixed columns), causing both `image:nginx` and `label.app=api` in `:find` to silently return 0 hits.
7. **`F-18.1` (`crates/clustivo-platform/src/diagnostics.rs:1806-1818` & `clustivo-gui/src/main.rs:176-184`):** (a) `parse_tracing_fmt_line` uses `split_once(": ")` before `prefix_and_target.rfind(": ")`, making span parsing unreachable dead code and corrupting target/callsite on spanned log lines; (b) `tracing_subscriber::fmt` writes unscrubbed tracing fields directly to `clustivo.log` on disk.
8. **`F-20.4` (`crates/clustivo-analysis/src/attack_paths.rs:804-815`):** `compute_egress_restricted_set` treats any denied/policied `(src -> dst)` cell in `ReachabilityMatrix` as an Egress policy on `src`, so an *Ingress* policy on destination B falsely clears `NoEgressNetPol` on source A.
9. **`F-16.5` (`crates/clustivo-gui/src/cli.rs:422`):** Headless `--snapshot` / `--sanitize` silently falls back to `MockCoreBackend` when default `~/.kube/config` is absent (even without `--demo`), risking false green CI outputs against mock data.
10. **`F-19.1` (`crates/clustivo-platform/src/paths.rs:230-235` & `daemon_transport.rs:327-357`):** `StandardPaths::ensure_private_dirs` omits `temp_dir`, causing `ensure_secure_socket_dir` to reject pre-existing `0o755` `<CLUSTIVO_HOME>/tmp` directories on Unix.

### Top 10 Highest-ROI Quick-Win Upgrades

| Rank | Feature | Effort | Upgrade |
| :---: | :---: | :---: | :--- |
| 1 | `F-17.3` | `[Quick Win - S]` | Compute SHA-256 of the extracted `staged_binary` for `StandaloneBinary` before writing `update_handoff.json` (and copy `target_exe` to `stage_dir` for Windows MSI trampoline) so all 4 self-updatable targets pass pre-swap verification cleanly. |
| 2 | `F-20.6` | `[Quick Win - S]` | Add `regarding` + `series.lastObservedTime` extraction helper shared by `startup_waterfall.rs` and `incidents.rs`, and align `incidents.rs` `directed_edges` polarity so `Node`/`Deployment` consistently beat leaf `Pod`s as `root_candidate`. |
| 3 | `F-20.8` | `[Quick Win - S]` | Fix `is_known_filter_column` in `sweep.rs` to accept `label.*`/`annotation.*` prefixes and route `image:` / bare `labels:` / `annotations:` predicates through dedicated record matchers (or add `image` support directly in `ColumnFilterExpr`). |
| 4 | `F-20.5` | `[Quick Win - S]` | Switch `update_pvc_volume_attributes_class` to `validate_rfc1123_dns_subdomain`, narrow `is_pod_resize_unsupported_message`, and include `status.initContainerStatuses` in `clustivo-analysis::extract_pod_resize_status`. |
| 5 | `F-20.2` | `[Quick Win - S]` | Gate CRD orphan detection behind an explicit `discovered_crd_counts` map (or mark CRDs `suppressed_by_annotation`/informational when snapshot is partial) so partial caches never recommend deleting live CRDs. |
| 6 | `F-18.1` | `[Quick Win - S]` | Wrap the `clustivo.log` `Mutex<File>` writer in a `ScrubbingLogWriter` calling `scrub_platform_secrets` per line and fix `parse_tracing_fmt_line` to parse spans before the target delimiter. |
| 7 | `F-20.3` | `[Quick Win - S]` | Probe `wgpolicyk8s.io/v1beta1` before `v1alpha2` (and `admissionregistration.k8s.io/v1` before `v1beta1`/`v1alpha1`) in `k8s/webhooks.rs`, and replace naive `format!("{}s", ...)` pluralization with a proper K8s pluralizer helper. |
| 8 | `F-16.5` | `[Quick Win - S]` | Fail closed in `build_headless_backend` when `--demo` is not passed and no kubeconfig exists, instead of silently emitting mock cluster snapshots in CI pipelines. |
| 9 | `F-20.7` | `[Quick Win - S]` | Run the 4 `fetch_prometheus_volume_stats` queries concurrently with `tokio::try_join!` and add an `ExternalPrometheusClient` overload so external Mimir/Thanos/Prometheus setups power `df-pv`. |
| 10 | `F-16.3` | `[Quick Win - S]` | Introduce a shared RFC 4180 CSV encoder with spreadsheet formula-injection neutralization (`'=`/`'+`/`'-`/`'@`) and empty-cell representation for `None` metrics across `host.rs` and `sweep.rs`. |

---

## Pillar 16 — Accessibility, Themes, i18n, Export & Supply-Chain (`F-16.1`–`F-16.5`)

### `F-16.1` — Theming System (Dark, Light, High-Contrast AAA, k9s High-Density)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0 DTO: `crates/clustivo-types/src/config.rs` (`ThemeKind::{Adaptive, StudioLight, HighContrast, K9sDense}`, `AppConfig::{theme, font_scale, reduced_motion}` at `config.rs:492,557`).
   - Layer 3 Theme Engine: `crates/clustivo-gui/src/theme.rs:33-591` (`ClustivoTheme`, `K8sStatusPalette`, `ElevationStops`, `relative_luminance`, `contrast_ratio`, `resolve_with_font_scale`, `resolve_cached_theme`).
   - Reduced-Motion & Scale Wiring: `crates/clustivo-gui/src/shell.rs:40-42,68,189,206,230`, `crates/clustivo-gui/src/views/settings.rs:115-120,255-266`, `crates/clustivo-gui/src/host.rs:2316`, `crates/clustivo-gui/src/cli.rs:133-136`.
   - Tests: `crates/clustivo-gui/src/theme.rs:599-631` (`semantic_status_badges_meet_wcag_aa_and_high_contrast_aaa`), `crates/clustivo-gui/tests/visual_layout_audit.rs`, `crates/clustivo-gui/tests/shell_audit.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Clean 5-level elevation stops (`bg_deep`, `bg_base`, `layer_01`–`layer_04`), `HighContrast` disables shadows (`card_shadow = Vec::new()`) and glass alpha (`surface_glass = stops.layer_01`), tabular numerals (`'tnum' 1, 'zero' 1`) applied to `ty_kpi` and `ty_mono_num`, `K9sDense` compacts row height (`24.0 * font_scale`, `cell_pad = 6.0`), thread-local cache avoids per-frame recomputation, and `reduced_motion` honors both `gui.config.reduced_motion` and OS `cx.is_reduced_motion()`.
   - **Gap 1 (`crates/clustivo-gui/src/theme.rs:599-631`):** The WCAG AA/AAA unit test only checks the 8 semantic status badge pairs (`running`, `pending`, `failed`, `terminating`, `prod_lock`, `read_only`, `info`, `neutral`). It does **not** assert WCAG AAA (`>= 7.0:1`) for `kit.c.text_base`, `kit.c.text_muted`, `kit.c.text_faint`, and `kit.c.text_accent` against `layer_01`/`layer_02`/`layer_03` surfaces, nor contrast of `pod_colors[0..8]` against `bg_base`/`layer_01` (e.g., `HighContrast` `text_faint = rgb(196, 202, 212)` on `layer_04 = rgb(62, 62, 62)` drops below `7.0:1`).
   - **Gap 2 (`crates/clustivo-gui/src/shell.rs:1627-1630`):** Toolbar theme-cycle button renders hardcoded English strings (`"Dark"`, `"Light"`, `"AAA"`, `"k9s"`) instead of localized `tr(lang, "theme.*")` keys.
   - **Gap 3 (`crates/clustivo-gui/src/main.rs:349`):** `--screenshot` computes `let dark = state.config.theme != ThemeKind::StudioLight`, which forces `ThemeKind::Adaptive` screenshots into dark mode with no CLI flag to test `Adaptive` in system-light mode.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Expand `theme.rs` WCAG contrast tests to assert every `(text_role × surface_layer)` pair and `pod_colors` meets AA (`4.5:1`) across all themes and AAA (`7.0:1`) on `HighContrast`, and localize `shell.rs:1627-1630` toolbar labels.
   - `[Medium - M]` Add colorblind-safe status discriminators (distinct shape/glyph prefixes alongside green/amber/red pills) plus user-selectable accent swatch overrides persisted in `config.toml`.

---

### `F-16.2` — OS Accessibility (AccessKit) & Localization (`clustivo-i18n`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 2.5 i18n Crate: `crates/clustivo-i18n/src/lib.rs:1-183` (`tr_key`, `tr_key_fmt`, `tr`, `tr_fmt`, `tr_plural`), `crates/clustivo-i18n/src/format.rs:1-128` (`format_bytes`, `format_millicores`, `format_age`, `format_number`, `format_utc_datetime_secs`, `format_utc_time_hms`), `crates/clustivo-i18n/src/tables.rs` (**683 keys**, 100% EN+VI parity).
   - AccessKit Wiring: `crates/clustivo-gui/Cargo.toml:42` (`rune` `accessibility` feature enabled), `crates/clustivo-gui/src/shell.rs:249,543,694,717,739,816,860-877,974,1033-1271,1343,1458,1485,1738,2022-2057,2188-2209,2408-2428` (`.label(...)` and `.a11y_hidden()` on decorative dividers/icons), `crates/clustivo-gui/src/views/error_logs.rs:435-442` (`.role("button").label(...)`).
   - Tests: `crates/clustivo-i18n/src/lib.rs:106-182` (`all_keys_are_unique_and_non_empty_in_every_locale`, `msg_key_enum_matches_string_table_100_percent`), `crates/clustivo-i18n/src/format.rs:94-127`, `crates/clustivo-gui/tests/error_logs_view_audit.rs`, `crates/clustivo-gui/tests/visual_layout_audit.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Zero-UI-dependency `clustivo-i18n`, compile-time `MsgKey` enum synced 1:1 with `tables::ENTRIES`, automated placeholder-set parity tests between EN and VI, pure-integer leap-year-tested UTC formatters with zero `chrono` dependency, and broad `.a11y_hidden()` hygiene on visual chrome.
   - **Bug 1 (`crates/clustivo-gui/src/views/error_logs.rs:344,357`):** Pagination icon buttons hardcode English AccessKit labels `.label("Previous page")` and `.label("Next page")` instead of localized `tr(lang, ...)` keys, breaking Vietnamese screen-reader localization.
   - **Bug 2 (`crates/clustivo-gui/src/shell.rs:342-345,475-477,518`):** Update banners render hardcoded English prose (`"Verified via Minisign Ed25519 + SHA-256"`, `"verified & staged. Ready to restart."`, `"Clustivo v{} available"`) bypassing `clustivo-i18n`.
   - **Gap 3 (`crates/clustivo-i18n/src/format.rs:21-31`):** `format_age` ignores `_lang` (`s`, `m`, `h`, `d` — fine for K8s compactness, though `vi` users in narrative cards receive English suffixes), and `docs/FEATURES.md` still states `508 keys` when `tables.rs` has grown to **683 keys**.
   - **Gap 4 (AccessKit Live Regions):** No headless AccessKit tree-snapshot assertion verifies that all interactive icon-only buttons across every view carry non-empty accessible names and that toast/error banners expose polite/assertive live-region semantics.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Replace all remaining hardcoded English UI/ARIA literals in `views/error_logs.rs` and `shell.rs` with `MsgKey` entries and add a CI test scanning `views/*.rs` + `shell.rs` for unlocalized `.label("...")` literals.
   - `[Medium - M]` Add a headless AccessKit tree audit in `shell_audit.rs` verifying zero unnamed interactive controls (`role == Button | TextInput | Switch` with empty name) across every `ActiveView` in both EN and VI.

---

### `F-16.3` — Export Bundles & Release CycloneDX SBOM

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Atomic Export Writer: `crates/clustivo-platform/src/os_utils.rs:584-606` (`write_export_file_atomic`: sibling `NamedTempFile` + `sync_all` + `persist`).
   - GUI Export Handlers: `crates/clustivo-gui/src/host.rs:2493-2595` (`ExportCapacity`, `ExportSanitizer`, `ExportJsonPath`), `crates/clustivo-gui/src/views/{capacity.rs:67-76,sanitizer.rs:41-51}`.
   - Analysis CSV/JSON Export: `crates/clustivo-analysis/src/sweep.rs:251-269` (`export_jsonpath_csv`, `export_jsonpath_json`).
   - Release SBOM Pipeline: `.github/workflows/release.yml:51,789-810,845-846` (SHA-256 verified `cargo-sbom-v0.10.0` producing `clustivo-${TAG}-sbom.cdx.json` CycloneDX 1.6 and `clustivo-${TAG}-sbom.spdx.json` SPDX 2.3, both hashed into `SHA256SUMS` and SLSA-attested).
   - Tests: `crates/clustivo-platform/src/os_utils.rs:724-738`, `crates/clustivo-gui/tests/release_pipeline_contract.rs:394,431-432`.
3. **Correctness & Edge-Case Audit:**
   - **Bug 1 (`crates/clustivo-gui/src/host.rs:2565-2579`):** `GuiAction::ExportJsonPath { csv: true }` manually formats CSV without RFC 4180 quoting on `r.key.cluster_id.0`, `namespace`, or `name` (even though `clustivo_analysis::export_jsonpath_csv` already exists with proper quoting at `sweep.rs:251`!), AND neither `host.rs` nor `sweep.rs:333` neutralizes CSV formula injection (leading `=`, `+`, `-`, `@`, `\t`, `\r` in annotations/labels/values when opened in Excel/LibreOffice).
   - **Bug 2 (`crates/clustivo-gui/src/host.rs:2505-2525`):** `GuiAction::ExportCapacity { json: false }` writes `row.cpu_usage_m.unwrap_or(0)` and `row.mem_usage_bytes.unwrap_or(0)`, making unavailable Metrics Server data indistinguishable from genuine `0m` / `0B` usage in exported spreadsheets.
   - **Gap 3 (`crates/clustivo-platform/src/os_utils.rs:584-606`):** `write_export_file_atomic` does not check `symlink_metadata(path)` for symlink targets before `persist` (though `persist`/rename replaces the symlink itself rather than following it on Unix, explicit refusal matches `backup.rs` and `diagnostics.rs` security posture).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Route `host.rs` JSONPath CSV export through `clustivo_analysis::export_jsonpath_csv`, emit empty CSV cells for `None` capacity usage, and add formula-injection escaping (`'` prefix on leading `=+-@`) in a shared CSV helper.
   - `[Medium - M]` Add a unified "Cluster Support Bundle (`.tar.gz`)" action exporting Neat YAML + sanitized capacity CSV + Popeye JSON + recent events + redacted error logs in one atomic archive.

---

### `F-16.4` — Sanitized Workspace Preset Bundles (Team Sharing Without SaaS)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Core Preset Engine: `crates/clustivo-core/src/presets.rs:1-1099` (`sanitize_url_template`, `contains_forbidden_secret_fields`, `export_workspace_preset`, `import_workspace_preset`, `import_workspace_preset_with_options`, pure in-memory `TomlParser` + serializer with `MAX_TOML_DEPTH = 64`).
   - Core Handlers: `crates/clustivo-core/src/real_ops.rs:1936-1975` (`handle_export_workspace_preset`, `handle_import_workspace_preset`).
   - GUI Wiring: `crates/clustivo-gui/src/task_manager.rs:521`.
   - Tests: `crates/clustivo-core/src/presets.rs:1018-1099` (`toml_parser_rejects_non_ascii_unicode_escapes_without_panicking`, `toml_parser_rejects_excessive_nesting_depth_without_stack_overflow`, `import_workspace_preset_aborts_without_wiping_malformed_promql_toml`).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Zero temp files (`SEC-14`), pre-loads existing TOML files before mutating so malformed local files abort cleanly (`XPLAT-10`), `allow_import_plugins = false` by default (`SEC-06` preventing untrusted preset command execution), and non-destructive merge preserving `global_read_only`, `kubeconfig_paths`, and credentials.
   - **Gap 1 (`crates/clustivo-core/src/presets.rs:163-177`):** `F-16.4` specifies exporting *"catalog folder structure, color tags, aliases, PromQL snippets, sanitizer suppressions, network profile templates"*. The current `WorkspacePresetBundle` exports `aliases`, `custom_label_columns`, `external_links`, `promql_snippets`, `plugins`, `policy_packs`, `app_projects`, and `keymaps` — it **omits** catalog folders/color tags (`cluster_overrides` sanitized metadata), sanitizer suppression rules (stored in SQLite), sanitized `NetworkProfile` templates (proxy host/port without keychain refs), and `F-20.8` `cluster_workspaces`.
   - **Bug 2 (`crates/clustivo-core/src/presets.rs:116-127`):** `contains_forbidden_secret_fields` only checks 8 substrings (`keychain_secret_ref`, `keychain_api_key_ref`, `kubeconfig_paths`, `authorization:`, `bearer `, `sk_live_`, `ghp_`, `akia`). It misses `github_pat_`, `sk-`, `-----begin `, `client-key-data`, `k8s-aws-v1.`, and JWTs (`eyj`) — all of which `clustivo_platform::scrub_platform_secrets` already detects!
   - **Gap 3 (`crates/clustivo-core/src/presets.rs:58-65`):** `export_workspace_preset` redacts `plugin.args` via `SafetyGuard::redact_text_secrets` but does not redact `plugin.command` or `promql_snippets[*].query` / `policy_packs` strings before checking `contains_forbidden_secret_fields`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Replace the ad-hoc substring list in `contains_forbidden_secret_fields` with `clustivo_platform::diagnostics::may_contain_secret` + `SafetyGuard::redact_text_secrets` diff detection so preset exports share the exact same K8s-hardened redaction bar as `F-18`.
   - `[Medium - M]` Bump `WorkspacePresetBundle` to `schema_version = 2` (keeping `v1` import compatibility) to include sanitized catalog folder/color-tag metadata, sanitizer suppression rules, secret-free `NetworkProfile` templates, and `cluster_workspaces`.

---

### `F-16.5` — Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - CLI Parser & Runners: `crates/clustivo-gui/src/cli.rs:34-1167` (`CliArgs`, `validate_explicit_kubeconfig`, `strip_volatile_yaml_lines`, `compute_unified_yaml_diff`, `run_headless_diff`, `run_headless_snapshot_with_backend_timeout`, `run_headless_sanitize_with_backend_timeout`, `execute_headless_cli`).
   - Binary Entrypoint: `crates/clustivo-gui/src/main.rs:219-269` (`handle_early_cli_modes`, compiles in both default `rune-ui` and `--no-default-features`).
   - Tests: `crates/clustivo-gui/src/cli.rs:1012-1167`, `crates/clustivo-gui/tests/round4_state_cli.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Concurrent `mpsc` receiver draining prevents channel deadlock (`GUI-01`), per-kind child `CancellationToken` cancels immediately on initial `ResourceBatch { is_reset: true }`, `--sanitize` hydrates all 20 sanitizer kinds and outputs JSON or SARIF 2.1.0, `--diff` strips volatile fields (`uid`, `resourceVersion`, `generation`, `creationTimestamp`, `selfLink`, `managedFields`), and stderr-only logging keeps `stdout` clean.
   - **Bug 1 (`crates/clustivo-gui/src/cli.rs:420-429`):** `build_headless_backend` falls back to `MockCoreBackend` whenever `cli.kubeconfig.is_none() && !has_available_kubeconfig(None)` even when `--demo` was **not** passed! In a CI job where `$KUBECONFIG` was misconfigured or unset, `clustivo --snapshot out.json` or `clustivo --sanitize report.sarif` silently succeeds (`exit 0`) with fake mock cluster data instead of failing closed!
   - **Gap 2 (`crates/clustivo-gui/src/cli.rs:547-552`):** `--snapshot` only watches 4 kinds (`Node`, `Deployment`, `Pod`, `Service`), omitting `StatefulSet`, `DaemonSet`, `Ingress`, `PersistentVolumeClaim`, and the Capacity Matrix (`F-16.5` specifies *"JSON/JSONL cluster health snapshots, Popeye sanitizer scores, and capacity matrices"*), and has no `--format jsonl` or `--capacity` option.
   - **Gap 3 (`crates/clustivo-gui/src/cli.rs:956-967`):** `--diff` exits `0` both when differences exist and when files are identical (standard diff tools / CI drift gates expect `--exit-code` or exit `1` on drift / `2` on error).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Fail closed in `build_headless_backend` when `!cli.demo && !has_available_kubeconfig(cli.kubeconfig.as_ref())`, returning a clear error telling the user to pass `--kubeconfig <path>` or `--demo`.
   - `[Medium - M]` Add `--capacity <OUT.JSON|CSV>`, `--format jsonl` streaming output for `--snapshot`, and `--fail-under <SCORE>` / `--exit-code` flags for CI quality gates (`--sanitize --fail-under 80`).

---

## Pillar 17 — Cross-Platform Fail-Closed Auto-Updater (`F-17.1`–`F-17.7`)

### `F-17.1` — Install-Method & Package-Manager Detection Matrix

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0 DTO: `crates/clustivo-types/src/update.rs:40-185` (`InstallOrigin` 14 variants, `is_self_updatable`, `manager_name`, `guided_upgrade_command`, `method_label`).
   - Layer 0.5 Detector: `crates/clustivo-platform/src/updater/origin.rs:1-882` (`detect_install_origin`, `detect_install_origin_with_probes`, `enclosing_app_bundle`, `homebrew_formula_for_exe`, `live_homebrew_cask_for_bundle`, `is_windows_program_files_path`, `is_macos_mount_readonly` via `libc::statfs` `MNT_RDONLY`, `probe_linux_package_owner` for `pacman`/AUR, `dpkg`, `rpm`).
   - Tests: `crates/clustivo-types/src/update.rs:451-530`, `crates/clustivo-platform/src/updater/origin.rs:519-882` (all 14 origins verified deterministically, including relative `$APPIMAGE` fail-safe and `\\?\` UNC prefix).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Canonicalizes `current_exe()`, validates formula/package names against option injection (`!starts_with('-')`, strict ASCII allowlist), bounds external package-manager probe timeouts to `2s`, handles `\\?\` Windows extended paths and `ProgramW6432`, and requires absolute `$APPIMAGE`.
   - **Minor Edge Case (`crates/clustivo-platform/src/updater/origin.rs:146-148`):** `detect_install_origin_with_probes` checks `WindowsScoop` and `Program Files`, but does **not** detect Windows WinGet per-user installs under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\...` (which currently classify as `StandaloneBinary`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Detect `%LOCALAPPDATA%\Microsoft\WinGet\Packages\` (`WindowsWinget`) and `%LOCALAPPDATA%\Programs\Clustivo` (`WindowsInstaller` per-user MSI) in `origin.rs` so WinGet users receive `winget upgrade Clustivo.Clustivo`.
   - `[Quick Win - S]` Replace `std::thread::sleep(Duration::from_millis(15))` in `probe_command_output` (`origin.rs:429`) with `std::thread::park_timeout` / bounded poll matching `os_utils.rs:251`.

---

### `F-17.2` — Release Discovery, Channels, 12h ETag Cache & Zero-Telemetry Opt-Out

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 HTTP Client: `crates/clustivo-platform/src/updater/http.rs:1-950` (`ALLOWED_UPDATE_HOSTS`, `validate_https_update_url`, `SsrfPolicy::public_only`, `SsrfSafeResolver`, `CancelWatcher`, `execute`, `stream_to_writer`).
   - Layer 2 Discovery & Cache: `crates/clustivo-core/src/updater.rs:50-1000` (`is_newer_version` SemVer 2.0.0 §11.4.3, `parse_github_releases_json_for_channel`, `interpret_github_http_response`, `check_github_release_cached_with`, `UpdateEngine::check_for_updates`).
   - Layer 3 Schedule: `crates/clustivo-gui/src/host.rs:6400-6465` (`WAKE_UPDATE_CHECK`, paused when `!state.visible`).
   - Tests: `crates/clustivo-platform/src/updater/http.rs:780-950`, `crates/clustivo-core/src/updater.rs:1815-2125`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Hardened `ureq` + `rustls` + `rustls-platform-verifier` (corporate MITM CAs), DNS-rebinding-proof `SsrfSafeResolver` blocking loopback/private/link-local/metadata/NAT64/6to4/Teredo/v4-mapped-v6, redirect host + port-443 pinning, `RedirectAuthHeaders::Never`, cooperative `CancelWatcher`, 12h atomic JSON cache with `If-None-Match` (`304 Not Modified`), rate-limit wait formatting, `CLUSTIVO_NO_UPDATE_CHECK` opt-out, and silent `ErrorKind::UpdateCheckUnavailable` offline handling.
   - **Gap 1 (`crates/clustivo-platform/src/updater/http.rs:446` & `crates/clustivo-core/src/updater.rs:920-955`):** `build_agent` hardcodes `.proxy(None)` and `HttpRequestOptions` has no optional proxy field. The `F-17.2` spec requires *"optional explicit `NetworkProfile` proxy"* so air-gapped/corporate desktops behind an HTTP/HTTPS/SOCKS5 proxy can still check for updates when configured.
   - **Minor Gap 2 (`crates/clustivo-core/src/updater.rs:1338-1350`):** When an automatic check fails offline (`UpdateCheckUnavailable`), `last_auto_attempt` is stamped so it throttles for 12h, **but** `last_release` is `None`, so the next check at line 1344 falls through cleanly only when `last_release` is `Some` — meaning if `check_for_updates(force: false)` is invoked twice while offline with no prior cache, the second call still hits the network instead of throttling on `last_auto_attempt` alone!
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Medium - M]` Add an optional `proxy_url: Option<String>` (with keychain credentials zeroized in memory) to `HttpRequestOptions` wired from an explicit `UpdateSettings.network_profile_id`, allowing corporate proxy users to check/download updates safely.
   - `[Quick Win - S]` Throttle repeated offline automatic checks in `UpdateEngine::check_for_updates` using `last_auto_attempt` even when `last_release` is `None` (using a shorter retry backoff like 30 min after offline failures).

---

### `F-17.3` — Fail-Closed Ed25519 Minisign, Streaming SHA-256 & Safe Archive Extraction

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Crypto & Extraction: `crates/clustivo-platform/src/updater/crypto.rs:1-1845` (`DEFAULT_RELEASE_MINISIGN_PUBKEY`, `compiled_release_minisign_pubkey`, `Ed25519PublicKey::verify` using `verify_strict`, `MinisignPublicKey`, `MinisignSignature`, `verify_minisign_signature`, `verify_trusted_comment_binds_filename`, `blake2b512`, `Sha256Hasher`, `verify_download`, `extract_binary_from_archive_file_to_path`, `validate_app_bundle`, `is_elf_payload`, `is_msi_payload`).
   - Layer 2 Staging Flow: `crates/clustivo-core/src/updater.rs:1476-1620` (`download_and_stage`).
   - Tests: `crates/clustivo-platform/src/updater/crypto.rs` (Minisign `Ed`+`ED`, tampered trusted comments, zip-slip, symlinks, entry caps, zip bombs).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Pure-Rust FIPS 180-4 SHA-256, RFC 7693 BLAKE2b-512, strict Ed25519 signature verification (`verify_strict`), `trusted comment` filename binding, `512 MiB` download cap, `256 MiB` extracted cap, `10,000` archive entry cap, symlink/hardlink/traversal rejection, and fail-closed refusal when no Minisign public key or `.minisig` exists.
   - **CRITICAL BUG 1 (`crates/clustivo-core/src/updater.rs:1548-1607` + `crates/clustivo-platform/src/updater/trampoline.rs:344-348`):** For `InstallOrigin::StandaloneBinary`, `download_path` is a `.tar.xz` or `.zip` archive whose digest is `expected_sha`. Lines 1548–1559 extract the `clustivo` executable into `staged_binary`, then line 1596 writes **`sha256_verified: expected_sha.clone()`** (the **archive's** hash!) into `update_handoff.json`. When the trampoline runs `atomic_swap_file_from_path_verified(&staged_path, &target_path, Some(&manifest.sha256_verified))` (`trampoline.rs:344`), it hashes the **extracted binary** and compares it against the **archive hash** — **100% guaranteed failure** on every `StandaloneBinary` archive self-update!
   - **Gap 2 (`crates/clustivo-platform/src/updater/crypto.rs:34`):** `DEFAULT_RELEASE_MINISIGN_PUBKEY` is currently `None` (intentionally awaiting keypair generation for `v0.1.0`). Must be populated before tagging `v0.1.0` so source/distro builds can also verify official releases without `CLUSTIVO_RELEASE_MINISIGN_PUBKEY`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` In `updater.rs:1548-1560`, compute `sha256_file(&extracted)` for `StandaloneBinary` and persist *that* digest as `manifest.sha256_verified` (plus add an end-to-end integration test executing `download_and_stage` → `run_staged_update_trampoline_with_options` on a `.tar.xz`/`.zip` archive!).
   - `[Quick Win - S]` Provision and pin the canonical `v0.1.0` Minisign public key in `DEFAULT_RELEASE_MINISIGN_PUBKEY` alongside `vars.CLUSTIVO_RELEASE_MINISIGN_PUBKEY` and switch `CLUSTIVO_SIGNING_POLICY=required`.

---

### `F-17.4` — Pure-Rust Self-Updating Trampoline, 3-OS Atomic Swap & 3-Second Rollback Watchdog

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Trampoline: `crates/clustivo-platform/src/updater/trampoline.rs:1-1964` (`stage_and_verify_update`, `run_version_smoke_probe`, `spawn_staged_update_trampoline`, `run_staged_update_trampoline_with_options`, `confirm_post_update_boot`, `acquire_single_instance_with_retry`, `atomic_swap_file_from_path_verified`, `rollback_binary_from_backup`, `swap_app_bundle_with`, `rollback_app_bundle_directory`, `install_macos_dmg_bundle`, `swap_app_bundle_privileged`, `run_windows_msi_direct`, `cleanup_stale_update_artifacts`).
   - Layer 3 Integration: `crates/clustivo-gui/src/cli.rs:193-258` (`process_post_update_startup`, `run_trampoline_from_manifest`), `crates/clustivo-gui/src/main.rs:233-249,383-405`, `crates/clustivo-gui/src/host.rs:6407-6425` (1.5s quit failsafe watchdog).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Zero `/bin/sh -c` or `.ps1` scripts, `0o600` symlink-refusing `update_handoff.json`, pre-quit `5s` `--version` smoke probe, `parent_pid <= 1` guard, `O_NOFOLLOW` pre-swap TOCTOU SHA-256 re-check, directory-aware `.app` rollback, Windows child-handle `drop(child)` before rollback (`XPLAT-03`), `argv`-quoted `osascript` elevation fallback, and `5s` `--post-update-handoff` single-instance lock retry.
   - **BUG 1 (`crates/clustivo-core/src/updater.rs:1572-1582` + `trampoline.rs:306-312`):** For `InstallOrigin::WindowsInstaller`, `staged_binary` is set to `target_exe.clone()` (`C:\Program Files\Clustivo\bin\clustivo.exe`). The trampoline process therefore executes *from* `C:\Program Files\Clustivo\bin\clustivo.exe` while invoking `msiexec.exe /i <msi> /passive /norestart` to overwrite that exact executable — triggering Windows file-in-use lock / forced reboot (`exit 3010`) instead of a clean zero-reboot upgrade!
   - **BUG 2 (`crates/clustivo-platform/src/updater/trampoline.rs:956-973` + `365-395`):** On macOS `.app` bundle updates, `spawn_relaunched_target` invokes `/usr/bin/open -n /Applications/Clustivo.app --args --post-update-handoff`. `/usr/bin/open` exits immediately with code `0` once LaunchServices spawns the app, so `monitor_post_launch_watchdog` sees `status.success() == true` and immediately declares `WatchdogVerdict::Healthy` in ~20ms — **completely bypassing the 3-second crash-rollback watchdog on macOS `.app` bundles**!
   - **Minor Gap 3 (`crates/clustivo-platform/src/updater/trampoline.rs:1022` & `949`):** Uses bare `std::thread::sleep` inside wait/watchdog loops (acceptable in production trampoline binary, though `park_timeout` is consistent with `os_utils.rs`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` For `WindowsInstaller`, copy `target_exe` into `stage_dir\clustivo-trampoline.exe` and spawn the trampoline from that temporary copy so `C:\Program Files\Clustivo\bin\clustivo.exe` has zero open handles during `msiexec.exe`.
   - `[Medium - M]` On macOS `.app` relaunch, monitor `update_handoff.json` transitioning to `RollbackState::Confirmed` (or launch `Clustivo.app/Contents/MacOS/clustivo` directly / poll LaunchServices PID for 3s) so early crashes of a newly swapped `.app` bundle genuinely trigger `rollback_app_bundle_directory`.

---

### `F-17.5` — macOS Code-Signing Anti-Downgrade & TCC Preservation

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Signing Engine: `crates/clustivo-platform/src/updater/macos_signing.rs:1-1106` (`MacosSigningKind`, `parse_codesign_dv_output`, `parse_designated_requirement_output`, `merge_designated_requirement`, `parse_security_identities`, `plan_update_signing_action`, `MacosSigningOps`, `SystemMacosSigningOps`, `prepare_staged_app_bundle_signing`, `finalize_swapped_app_bundle`, `collect_nested_signable_paths`).
   - Trampoline Hook: `crates/clustivo-platform/src/updater/trampoline.rs:1147-1166` (stages `.app` in user-owned tempdir before checking/re-signing so `login.keychain-db` works even when `/Applications` requires elevation).
   - Core Diagnostics: `crates/clustivo-core/src/updater.rs:1010-1065` (`evaluate_macos_signing_warning`, `inspect_macos_signing_warning_with`, `UpdateStatusSnapshot.signing_warning`).
   - Tests: `crates/clustivo-platform/src/updater/macos_signing.rs:694-1106` (comprehensive cross-OS `MockSigningOps` state-transition suite).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Full Apple chain check (`Developer ID Certification Authority` + `Apple Root CA` + non-empty `TeamIdentifier`), fail-closed refusal on Apple Developer ID team mismatch or downgrade to ad-hoc/unsigned/local cert, fail-closed refusal on `OtherSigned -> Unsigned/AdHoc`, deepest-first inside-out re-signing preserving macOS Keychain/TCC grants for `LocalPersistentCert`, and post-swap `xattr -dr com.apple.quarantine` + `lsregister -f` + `codesign --verify --deep --strict`.
   - **Minor Edge Case (`crates/clustivo-platform/src/updater/macos_signing.rs:641-664`):** `collect_nested_signable_paths` signs `.framework`, `.app`, `.xpc`, `.appex`, `.dylib`, `.so`, and outer `.app`, which covers Rune's single binary + any dylibs; if helper executables are ever shipped under `Contents/Helpers/` without extensions, adding Mach-O magic detection (`0xFEEDFACF` / `0xCAFEBABE`) would cover them automatically.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add Mach-O magic-header detection in `collect_nested_signable_paths` for any non-extension helper binaries under `Contents/MacOS` or `Contents/Helpers`.
   - `[Quick Win - S]` Surface a clickable "How to create a local persistent signing certificate" guidance tooltip next to `signing_warning` in Settings → Updates on macOS ad-hoc builds.

---

### `F-17.6` — Desktop Update UX, Release Notes Preview, Skip Version & Active-Session Guardrails

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - GUI State & Actions: `crates/clustivo-gui/src/state.rs:1694-1698,1871-1880,2300-2342,2631-2656,5219-5245,5369-5372`, `crates/clustivo-gui/src/host.rs:4689-4820,6361-6425`.
   - Update Banner & Modal: `crates/clustivo-gui/src/shell.rs:140,273-552` (`render_update_banner`), `crates/clustivo-gui/src/views/settings.rs` (Update Settings card).
   - Active Session Guard: `crates/clustivo-core/src/updater.rs:1798-1812` (`build_active_sessions_warning`).
   - Tests: `crates/clustivo-gui/src/state.rs:6511-6630`, `crates/clustivo-gui/tests/shell_audit.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Queued `update_modal_pending` never interrupts active modals, `quitting_for_update` cleanly bypasses minimize-to-tray and resets to `false` on every `UpdateState::Error`/`Unavailable`/`Idle` and `CoreEvent::Error`, `1.5s` exit watchdog prevents hung teardown, and release notes strip CI installation boilerplate.
   - **Bug 1 (`crates/clustivo-gui/src/shell.rs:342-345,475-477,518`):** Three user-visible update banner messages are hardcoded English strings instead of EN/VI i18n keys.
   - **Gap 2 (`crates/clustivo-gui/src/shell.rs:526-532`):** On `ExternallyManaged` banner, the button labeled `tr(lang, "update.copy_command_btn")` ("Copy Upgrade Command") dispatches `GuiAction::OpenUpdateModal` instead of directly copying `origin.guided_upgrade_command()` to the clipboard.
   - **Gap 3 (`crates/clustivo-core/src/updater.rs:1798-1812`):** `build_active_sessions_warning` checks active terminals and port-forwards; verify unsaved YAML edits (`gui.inspector.yaml_dirty`) are also included in the pre-restart confirmation gate (`F-17.6` specifies *"live Pod exec/local shells, active port-forwards, or unsaved YAML edits"*).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Localize the 3 banner strings in `shell.rs`, make the `ExternallyManaged` banner's "Copy Upgrade Command" button copy directly (with toast) alongside a separate "Details" button, and include `gui.inspector.yaml_dirty` in the active-session restart confirmation dialog.
   - `[Quick Win - S]` Disable the banner/modal "Cancel" button explicitly once `UpdateStage::Installing | UpdateStage::Finalizing` begins so users cannot trigger confusing cancel races during atomic handoff.

---

### `F-17.7` — Day-1 Signed Release Pipeline Alignment (`release.yml`)

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace (`file:line`):**
   - Release Workflow: `.github/workflows/release.yml:1-1074` (`plan` policy resolver `79-143`, preflight signing guard `146-207`, 6-target matrix `216-234`, SHA-256 verified `cargo-dist 0.34.0`, `cargo-sbom v0.10.0`, `wix3141rtm`, `appimagetool 1.9.1`, Phase 1 Windows Authenticode `333-376`, WiX v3 setup `378-424`, AppImage `434-496`, macOS `.app`+`.dmg`+notarization `498-643`, Phase 2 Windows signing `645-688`, MSI ProductCode extraction `690-715`, SBOM `789-810`, `SHA256SUMS` required-artifact gate `812-857`, SLSA provenance `859-862`, Cosign+GPG `864-924`, Minisign + `minisign -V` `926-978`, publish guard `1005-1019`).
   - WiX Installer: `crates/clustivo-gui/wix/main.wxs:1-143` (stable `UpgradeCode`, `ProgramFiles64Folder`, `PATH`, Start Menu shortcut, `LICENSE`).
   - CI & Contract Tests: `.github/workflows/ci.yml:1-321`, `crates/clustivo-gui/tests/release_pipeline_contract.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Every external installer/binary download (`cargo-dist`, `cargo-sbom`, `wix314-binaries.zip`, `appimagetool` x86_64/aarch64) is SHA-256 verified, all GitHub Actions are pinned to immutable commit SHAs, `CLUSTIVO_SIGNING_POLICY` supports smooth initial `optional` releases and fail-closed `required` production signing, Minisign trusted comment (`"clustivo ${TAG} SHA256SUMS"`) matches `crypto.rs:413` verifier exactly, and `msi-product-code-*.txt` is staged out of `target/distrib/` before upload.
   - **Minor Verification Gap (`.github/workflows/release.yml:333-432`):** After `dist build` packs the Windows `.zip` and `.msi`, there is no post-pack assertion checking `Get-AuthenticodeSignature` on the `clustivo.exe` inside the `.zip` to guarantee `dist build` did not re-link and strip Phase 1's Authenticode signature.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add a 5-line PowerShell post-pack verification in `Sign Windows artifacts` checking `Get-AuthenticodeSignature` on `clustivo.exe` extracted from the built `.zip` (when signing is enabled) to guarantee Phase 1's signature survived `dist build`.
   - `[Medium - M]` Add an automated Homebrew Tap / WinGet / Scoop manifest PR job consuming `SHA256SUMS` and `msi-product-code-*.txt` on tagged non-prerelease publishes.

---

## Pillar 18 — Application Error Logging & Diagnostics (`F-18.1`–`F-18.6`)

### `F-18.1` — Rotating File Log, Tracing Capture Layer & Live Burst-Collapsed Ring Buffer

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Engine: `crates/clustivo-platform/src/diagnostics.rs:34-224` (constants, `init_process_session`, `rotate_log_file_if_oversized` 5 MiB symlink-safe, `try_open_log_file` `0o700`/`0o600`), `937-1135` (`DiagnosticRingBuffer` 500-cap with 60s burst collapse & `BreadcrumbRingBuffer` 15-cap), `1310-1660` (`TracingDiagnosticLayer`, `SuppressBenignUpstreamLayer`), `1732-1860` (`read_recent_log_file_after`, `parse_tracing_fmt_line`).
   - Layer 3 Bootstrap: `crates/clustivo-gui/src/main.rs:146-210` (`format_startup_session_banner`, `init_tracing` composing file/stderr layer + `SuppressBenignUpstreamLayer` + `TracingDiagnosticLayer::global()`).
   - Tests: `crates/clustivo-platform/src/diagnostics.rs` unit tests, `crates/clustivo-gui/src/main.rs:527-545`, `crates/clustivo-core/tests/error_logs_diagnostics.rs`.
3. **Correctness & Edge-Case Audit:**
   - **BUG 1 (`crates/clustivo-gui/src/main.rs:176-184`):** `tracing_subscriber::fmt::layer().with_writer(Mutex::new(file))` writes raw `tracing::*!` events directly to `<state_dir>/clustivo.log` **without** running `scrub_platform_secrets`. While `TracingDiagnosticLayer` scrubs fields for the in-memory ring buffer (`diagnostics.rs:1244`), any tracing event across any crate carrying URL userinfo, a Bearer token, or a secret ends up in plaintext in `clustivo.log` (which users can open/attach via `OpenAppLogFile`).
   - **BUG 2 (`crates/clustivo-platform/src/diagnostics.rs:1806-1823`):** Inside `parse_tracing_fmt_line`, line 1806 executes `let (prefix_and_target, after_target) = after_level.split_once(": ")?;`, and then line 1810 checks `if let Some(last_colon_space) = prefix_and_target.rfind(": ")`. Because `split_once(": ")` returns the substring *before* the very first `": "`, `prefix_and_target` can **never** contain `": "`! Consequently, lines 1810–1818 are mathematically unreachable dead code, `span_trace` is always empty when parsing `clustivo.log`, and any spanned log line (e.g. `outer{k=1}:inner: clustivo_k8s::watch: crates/.../watch.rs:42: msg`) corrupts `target` to `"outer{k=1}:inner"`, drops `callsite` (`None`), and leaks `"clustivo_k8s::watch: crates/.../watch.rs:42:"` into `message`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Wrap the `clustivo.log` writer in a lightweight `ScrubbingLogWriter(Mutex<File>)` that calls `scrub_platform_secrets` before writing to disk, guaranteeing zero plaintext secrets in `clustivo.log`.
   - `[Quick Win - S]` Fix `parse_tracing_fmt_line` (`diagnostics.rs:1806`) to iteratively peel `<span_chain>: ` segments before `<target>: [<file.rs>:<line>: ]<message>` and add a unit test with nested spans + file/line callsite.

---

### `F-18.2` — Deadlock-Free Scrubbed Panic Hook

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Hook: `crates/clustivo-platform/src/diagnostics.rs:73-105` (`IN_DIAGNOSTIC_PANIC_HOOK`, `DIAGNOSTIC_REENTRY_DEPTH`, RAII guards), `957-972` (non-blocking `try_lock()` with poison recovery inside `DiagnosticRingBuffer::record_entry`), `1145-1226` (`install_diagnostic_panic_hook` `Once`-guarded, `record_panic_diagnostic` scrubbing payload + home paths, emitting `tracing::error!(error_code = "PANIC", ...)` with direct ring fallback, chaining onto `prev(info)`).
   - Layer 3 Activation: `crates/clustivo-gui/src/main.rs:209` (installed in both GUI and CLI modes).
   - Tests: `crates/clustivo-core/tests/error_logs_diagnostics.rs` (panic secret/home-path scrubbing & reentry safety).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Strictly idempotent (`Once`), immune to recursive panics (`IN_DIAGNOSTIC_PANIC_HOOK` + `DIAGNOSTIC_REENTRY_DEPTH`), immune to mutex deadlocks (`try_lock()` + poison recovery), scrubs secrets and OS usernames before logging, and preserves default/chained panic output.
   - **Minor Note:** Does not attach a scrubbed `std::backtrace::Backtrace::capture()` snippet when `RUST_BACKTRACE` is unset (acceptable for fast minimal panic capture; optional opt-in backtrace capture is a nice upgrade).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Capture a bounded (top 16 frames), home-path-scrubbed `std::backtrace::Backtrace::force_capture()` inside `record_panic_diagnostic` detail so user bug reports from panics include actionable stack frames even without `RUST_BACKTRACE=1`.

---

### `F-18.3` — SQLite Structured Persistence (`app_error_logs` v3), Auto-Capture & Clear Watermark

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 SQLite v3: `crates/clustivo-platform/src/store.rs:22` (`LATEST_SCHEMA_VERSION = 3`), `363-395` (`app_error_logs` table + 3 indexes: `idx_app_error_logs_time`, `idx_app_error_logs_sev_src`, `idx_app_error_logs_fingerprint_time`), `1039-1305` (`insert_or_collapse_app_error_log` with 60s burst collapse & `MAX_STORED_APP_ERROR_LOGS = 2,000` retention cap, WAL read-pool `list_app_error_logs`, `clear_app_error_logs`).
   - Clear Watermark: `crates/clustivo-platform/src/diagnostics.rs:1665-1731` (`load_logs_cleared_after`, `save_logs_cleared_after` `0o600` atomic, `clear_persisted_log_file`).
   - Layer 2 Merge & Handlers: `crates/clustivo-core/src/diagnostics.rs:583-670` (`merge_error_log_sources`), `crates/clustivo-core/src/real_ops.rs:2712-2890` (`record_app_error`, `emit_and_record_error`, `handle_list_app_error_logs`, `handle_record_app_error_log`, `handle_clear_app_error_logs`), `crates/clustivo-core/src/real.rs:1479,3702-3730,3816`.
   - Layer 3 Live Drain: `crates/clustivo-gui/src/state.rs:5488-5782` (`push_app_error_log`, `merge_app_error_logs`, `drain_live_diagnostics_from`, `drain_global_live_diagnostics`), called at `host.rs:927,5545,6490` and `task_manager.rs:865`.
   - Tests: `crates/clustivo-platform/src/store.rs:2373-2510`, `crates/clustivo-core/tests/error_logs_diagnostics.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Schema v3 migration + WAL reader pool cleanly isolate UI reads from writes, 2,000-row retention cap executes inside the insert transaction, Windows-resilient `diagnostics_state.json` clear watermark prevents cleared logs from resurrecting on open-handle locks, and `Cancelled` errors are skipped.
   - **Gap 1 (`crates/clustivo-core/src/real_ops.rs:2771-2783`):** `emit_and_record_error` is marked `#[allow(dead_code)]`. Top-level `RealCoreBackend::execute` errors (`real.rs:3816`) and one watch error (`real.rs:1479`) call `record_app_error`, **but** other background async tasks (log streaming, port-forward rebind failures, terminal I/O errors) that send `CoreEvent::Error(...)` directly over `events` bypass `record_app_error` and never persist to SQLite `app_error_logs`.
   - **Bug 2 (`crates/clustivo-gui/src/host.rs:664-666`):** `ListAppErrorLogs`, `ClearAppErrorLogs`, `ExportDiagnosticReport`, and `OpenAppLogFile` all share `(TaskSlot::ErrorLogs, SpawnPolicy::ReplacePrevious)`. Clicking "Reload" or "Open Log File" immediately after "Export Markdown" cancels the in-flight `ExportDiagnosticReport` task!
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Replace direct `events.send(CoreEvent::Error(...))` calls in background watch/log/port-forward tasks with `self.emit_and_record_error(...)` (removing `#[allow(dead_code)]`), and split `TaskSlot::ErrorLogs` vs `TaskSlot::ErrorLogsExport` (or use `SpawnPolicy::Concurrent` for `ExportDiagnosticReport` / `OpenAppLogFile`).
   - `[Quick Win - S]` Flush live `DiagnosticRingBuffer` `Error`/`Panic` entries captured via `TracingDiagnosticLayer` periodically (or on shutdown) into SQLite `app_error_logs` so structured tracing errors with `span_trace` survive restarts without relying on `clustivo.log` text reparsing.

---

### `F-18.4` — Two-Tier Kubernetes-Hardened Secret & Home-Path Redaction

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Capture-Time Scrubber: `crates/clustivo-platform/src/diagnostics.rs:228-880` (`may_contain_secret` zero-alloc prefilter, `scrub_platform_secrets`, `scrub_url_userinfo`, `scrub_sensitive_query_params`, `scrub_http_auth_schemes`, `scrub_known_token_prefixes`, `scrub_jwts`, `scrub_sensitive_kv_pairs`, `redact_home_path_segments`).
   - Layer 2 Write/Export Redactor: `crates/clustivo-core/src/diagnostics.rs:78-137` (`redact_diagnostic_text` composing `SafetyGuard::redact_text_secrets` + `scrub_platform_secrets` + `scrub_kube_cert_and_eks_lines` + `redact_home_path_segments`), `344-418` (`format_bundle_json`).
   - Tests: `crates/clustivo-platform/src/diagnostics.rs`, `crates/clustivo-core/tests/error_logs_diagnostics.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Fast zero-allocation prefilter for clean lines, covers URL userinfo, AWS/GitHub/AI/Slack/GCP token prefixes, JWTs, EKS `k8s-aws-v1.*`, PEM private keys & certs, K8s `Secret` `data`/`stringData`, `last-applied-configuration`, kubeconfig cert/key blobs, `.dockerconfigjson`, and Unix/macOS/Windows home directory usernames (`/Users/`, `/home/`, `<drive>:\Users\`).
   - **Gap 1 (`crates/clustivo-core/src/diagnostics.rs:344-400`):** `format_bundle_json` redacts `entry.message`, `entry.detail`, `entry.callsite`, `entry.error_code`, and `entry.span_trace`, **but does NOT run `redact_diagnostic_text` on `entry.target`, `entry.thread_name`, or `entry.cluster_id`** (e.g., if a user named a kubeconfig context with a path or username `/Users/alice/kube.yaml`, `cluster_id` leaks the OS username into exported JSON bundles!).
   - **Gap 2 (`crates/clustivo-platform/src/diagnostics.rs:640-780`):** Capture-time `scrub_sensitive_kv_pairs` skips YAML multiline block scalars (`|`, `|-`, `>`, `>-`) on line 765 — acceptable when PEM blocks follow (handled by PEM state machine), **but** a multiline `token: |\n  eyJ...` or `password: |\n  supersecret` where the secret is on the next line without a JWT/known prefix is not scrubbed by `scrub_platform_secrets` (only caught at export time by `SafetyGuard::redact_text_secrets` for `kind: Secret`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Pass `entry.target`, `entry.thread_name`, and `entry.cluster_id` through `redact_diagnostic_text(..., true)` inside `format_bundle_json` (and redact `cluster_id` home paths in Markdown headers too).
   - `[Quick Win - S]` Track indented YAML block-scalar continuation lines after sensitive keys (`password: |`, `token: |-`, `kubeconfig: |`) in `scrub_platform_secrets` so multiline secret scalars are scrubbed at capture time.

---

### `F-18.5` — Dedicated Error Logs Triage View (`:errors` / `:errlog`), Unread Badge & Enriched Detail Modal

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - Dedicated View & Detail Modal: `crates/clustivo-gui/src/views/error_logs.rs:1-877` (`render`, severity/session/source/search filters, 50-row pagination, `×N` burst pill, `mount_error_log_detail_modal` 760px `Dialog` with summary strip, wrapped message, KV metadata card, collapsible redacted raw detail + Copy Raw, redacted Markdown preview, and wrapping footer).
   - Navigation, Unread Badges & Entrypoints: `crates/clustivo-gui/src/shell.rs:227` (`SidebarToggle::unread`), `838,866-877` (icon rail badge + a11y label), `1765,1786,1793-1794` (Developer & Operator sidebar personas with crimson unread badge), `2269` (bottom dock link), `2402-2428` (status bar quick button), `crates/clustivo-gui/src/views/settings.rs:319-346` (Settings → Diagnostics card).
   - Tests: `crates/clustivo-gui/tests/error_logs_view_audit.rs` (`960x620` & `1280x800`, EN + VI, burst collapse, Detail Modal).
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Cleanly separated from Kubernetes Pod Logs (`BottomDockTab::Logs`), wraps cleanly at `960x620` in both EN and VI, displays `×N` burst badges, clears unread badge on view open, preserves Detail Modal scrollability, and zero raw `Debug` strings (`source_label` / `origin_label` localized).
   - **Bug 1 (`crates/clustivo-gui/src/views/error_logs.rs:344,357`):** Pagination buttons use hardcoded English AccessKit labels `.label("Previous page")` and `.label("Next page")` instead of EN/VI `tr(lang, ...)` keys.
   - **Minor Gap 2 (`crates/clustivo-gui/src/views/error_logs.rs:780-810`):** `mount_error_log_detail_modal` recomputes `redact_diagnostic_text` + `format_single_error_markdown` on every render frame while the modal is open (fast for typical entries, though caching per `(selected_app_error_id, revision)` eliminates redundant string work on large stack traces).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Localize `"Previous page"` / `"Next page"` in `views/error_logs.rs:344,357` and cache the formatted redacted Markdown preview for the currently selected `entry_id` in `GuiState`.
   - `[Quick Win - S]` Add a quick cluster-filter dropdown chip on the Error Logs toolbar so multi-cluster operators can isolate errors from a single failing cluster in 1 click.

---

### `F-18.6` — Sanitized Bug Report Copy, Bounded Export Bundles, Prefilled GitHub Issue & OS Log File Opener

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace (`file:line`):**
   - Report Formatters & GitHub Issue URL: `crates/clustivo-core/src/diagnostics.rs:175-579` (`format_single_error_markdown`, `format_bundle_markdown`, `format_bundle_json`, `build_prefilled_github_issue_url`, `build_prefilled_github_issue_url_with_budget` enforcing `1950` Win / `7500` Unix bytes via binary search + `validate_external_url`, `save_diagnostic_report_to_dir` `0o600` symlink-refusing + 30-file prune, `save_diagnostic_report_to_path`).
   - OS Log File Opener: `crates/clustivo-platform/src/os_utils.rs:469-520` (`open_local_file_in_os`: rejects missing, non-regular, and symlink targets; `open --` on macOS, `explorer.exe` on Windows with `CREATE_NO_WINDOW`, `xdg-open` on Linux; async child reaper).
   - Core & GUI Dispatch: `crates/clustivo-core/src/real_ops.rs:2892-3020`, `crates/clustivo-gui/src/host.rs:5430-5568`, `crates/clustivo-types/src/command.rs` (all 5 diagnostic commands `is_cluster_mutation() == false`).
   - Tests: `crates/clustivo-platform/src/os_utils.rs:762-780`, `crates/clustivo-core/tests/error_logs_diagnostics.rs`.
3. **Correctness & Edge-Case Audit:**
   - **Verified Strengths:** Binary-search char-boundary URL truncation respects both Windows `1950`-byte and Unix `7500`-byte budgets without splitting UTF-8 code points or percent-escapes, validates final URL prefix (`https://github.com/era-oss/clustivo/issues/new`), enforces `0o600` + symlink refusal on saved reports with 30-file pruning, `MockCoreBackend` safely no-ops `OpenAppLogFile` in tests, and all 5 commands work under `global_read_only` / Prod locks.
   - **Minor Hardening Note (`crates/clustivo-platform/src/os_utils.rs:509-515`):** On Linux, `xdg-open` receives `.arg(path)` directly; asserting `path.is_absolute()` (or rejecting filenames starting with `-`) hardens `open_local_file_in_os` for any future non-`StandardPaths` callers.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Assert `path.is_absolute()` in `open_local_file_in_os` and add a "Reveal Reports Folder" action in Settings → Diagnostics so users can immediately attach saved `.md`/`.json` bundles to GitHub issues.

---

## Pillar 19 — Cross-Platform User-Space Daemon (`F-19.1`–`F-19.6`)

> **HEAD `2dfdb52` Snapshot:** Wave 1 (Layer 0 DTOs/commands/config/errors, Layer 0.5 `daemon_transport.rs` + `StandardPaths` helpers, and Layer 2.5 EN+VI `daemon.*` i18n keys) is **committed and tested** on `2dfdb52`. Layer 1 (`ClusterPool::active_ssh_tunnel_count`), Layer 2 (`clustivo-core::daemon::*`), and Layer 3 (`clustivo-gui` CLI/shell/settings) are actively landing next.

### `F-19.1` — Hardened Cross-Platform Local IPC Transport (`AF_UNIX` & Windows Named Pipes)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS` *(Layer 0.5 landed on `2dfdb52` — deep FFI & security audit complete)*
2. **End-to-End Code Trace (`file:line`):**
   - Layer 0.5 Transport: `crates/clustivo-platform/src/daemon_transport.rs:1-1930` (`DaemonEndpoint`, `resolve_daemon_endpoint`, `resolve_unix_socket_path_for`, `ensure_secure_socket_dir`, `validate_unix_connect_target`, `DaemonStream`, `DaemonLock` (`flock`+`O_NOFOLLOW` / `LockFileEx`), `DaemonListener` (stale-socket probe, `0o600`, `peer_cred` UID check, `(st_dev, st_ino)` cleanup; Windows SDDL `O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{ME|HI})`, `reject_remote_clients(true)`, cancel-safe `next_server` rotation), `connect_stream` (Unix peer UID + Windows `GetSecurityInfo` owner SID verification), `spawn_detached_daemon` (`setsid` + reaper thread / `StdioInheritGuard` + `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`), `is_pid_alive`, `terminate_pid`, `PidFileGuard`).
   - Layer 0.5 Paths: `crates/clustivo-platform/src/paths.rs:212-227` (`daemon_socket_path`, `daemon_lock_path`, `daemon_pid_path`).
   - Tests: `crates/clustivo-platform/src/daemon_transport.rs:1555-1930`, `crates/clustivo-platform/src/paths.rs:300-355`.
3. **Correctness & Edge-Case Audit (Linux / macOS / Windows FFI & Security):**
   - **BUG 1 (`crates/clustivo-platform/src/paths.rs:230-235` + `daemon_transport.rs:327-357`):** For `CLUSTIVO_HOME` sandboxes, `resolve_unix_socket_path_for` selects `<temp_dir>/daemon.sock` (`<home>/tmp/daemon.sock`). However, `StandardPaths::ensure_private_dirs()` does **not** create or `0o700`-clamp `self.temp_dir`! If `<home>/tmp` already exists with standard `0o755` umask permissions (e.g. created by `mkdir` or a test fixture), `ensure_secure_socket_dir` (`daemon_transport.rs:330`) fails closed with `"insecure permissions 0o755 on daemon socket directory"` instead of clamping or isolating inside a `0o700` subdirectory (`<temp_dir>/clustivo-sock`).
   - **BUG 2 (`crates/clustivo-platform/src/daemon_transport.rs:124-130`):** On Windows, `DaemonEndpoint::from_override` only checks `starts_with(r"\\.\pipe\") || starts_with(r"\\?\pipe\")` and accepts an empty pipe name (`\\.\pipe\`), control characters, NUL bytes, or trailing backslashes, deferring validation errors to opaque Win32 `CreateNamedPipeW` failures.
   - **BUG 3 (`crates/clustivo-platform/src/daemon_transport.rs:1068-1097`):** `PidFileGuard::write` checks `symlink_metadata(path)` on the PID file itself, **but** calls `std::fs::create_dir_all(parent)` without checking whether `parent` is a symlink or calling `ensure_private_dir(parent)` (`0o700` on Unix).
   - **BUG 4 (`crates/clustivo-platform/src/daemon_transport.rs:1469-1499` & `514-530`):** On Windows, `windows_platform::try_acquire_lock` does not check `symlink_metadata(lock_path)` for reparse points/symlinks before opening `lock_path` (unlike Unix `O_NOFOLLOW`), and `DaemonLock::acquire_with_timeout` executes blocking filesystem opens/locks directly on the async Tokio worker thread in a `10ms` loop.
   - **Minor FFI Note (`crates/clustivo-platform/src/daemon_transport.rs:285` & `1520`):** (a) `resolve_unix_socket_path_for` measures `sock_str.len()` via `to_string_lossy()` rather than exact `OsStrExt::as_bytes().len()`; (b) in `windows_platform::is_pid_alive`, if `WaitForSingleObject(handle, 0)` returns `WAIT_FAILED`, `wait_rc != WAIT_TIMEOUT` silently reports `false` (dead) without inspecting `GetLastError`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Clamp `self.temp_dir` in `StandardPaths::ensure_private_dirs()` (or nest sandbox sockets under `<temp_dir>/clustivo-ipc/daemon.sock`), validate non-empty safe pipe names in Windows `from_override`, add `ensure_private_dir` + parent symlink checks in `PidFileGuard::write`, and add Windows reparse-point refusal in `try_acquire_lock`.
   - `[Quick Win - S]` Wrap `DaemonLock::try_acquire` inside `tokio::task::spawn_blocking` within `acquire_with_timeout` so slow NFS/SMB home directories never stall async Tokio worker threads.

---

### `F-19.2` — Versioned 16 MiB NDJSON Protocol, Pub/Sub Fan-Out & Per-Request Cancellation

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/daemon.rs:1-119` (`DaemonClientKind`, `DaemonStatusInfo`), `crates/clustivo-types/src/command.rs:612-614,899-901,1164` (`CoreCommand::{GetDaemonStatus,StopDaemon,RestartDaemon}`, `CoreEvent::DaemonStatusUpdated`), `crates/clustivo-types/src/error.rs` (`ErrorKind::{DaemonBusy,DaemonBuildMismatch}`).
   - Remaining Wiring Specified (`docs/research-broomie-daemon.md` §4.4): `crates/clustivo-core/src/daemon/{protocol.rs,pubsub.rs,server.rs}` (`DAEMON_PROTOCOL_VERSION = 1`, `MAX_DAEMON_FRAME_BYTES = 16 MiB`, `read_bounded_line`, `FrameWriteError::RejectedBeforeWrite`, K8s secret-redacted `SafeNdjsonEnvelope`, `DaemonEventBus` 256-cap retained topics, `AbortHandleOnDrop` two-tier panic isolation, `ClientFrame::Cancel`).
3. **Correctness & Edge-Case Audit:**
   - **Landed Contract Check:** `DaemonStatusInfo` uses `#[serde(default)]` on every field and `pid: Option<u32>` (cleanly representing standalone mode without magic `0`), with serde round-trip and `{}` minimal-default tests passing at `daemon.rs:68-118`.
   - **Wiring Risk to Guard:** Ensure `DaemonTopic` includes `BreakGlassState` (per `spec-f20-p0.md` §7.2) so multiple GUI/CLI clients stay synced when a Break-Glass Prod unlock timer expires, and verify `SafeNdjsonEnvelope` chains `SafetyGuard::redact_text_secrets` + `scrub_platform_secrets` so corrupt `SecretRevealed`/`PatchSecretData` frames never leak secret bytes.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add a fuzz/property unit test feeding truncated, oversized (`16 MiB + 1`), and secret-laden malformed NDJSON frames through `read_frame` to prove pre-buffering caps and zero secret leakage.
   - `[Medium - M]` Add optional `zstd`/gzip frame compression negotiation in `ClientFrame::Hello` for multi-megabyte `ResourceBatch` initial snapshots on 50k+ pod clusters.

---

### `F-19.3` — Shared Warm `RealCoreBackend`, Persistent Port-Forwards, SSH Tunnels & Single-Writer SQLite

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-k8s/src/pool.rs:203` (`ClusterSession::has_active_ssh_tunnel`), `crates/clustivo-types/src/config.rs:518-522,569-570` (`daemon_enabled = true`, `daemon_keep_alive_on_close = true`), `crates/clustivo-types/src/daemon.rs:48-59`.
   - Remaining Wiring Specified (`docs/research-broomie-daemon.md` §4.3–4.4): `ClusterPool::active_ssh_tunnel_count()`, `DaemonServer` hosting one `Arc<RealCoreBackend>`, decoupling `StartPortForward` lifetime from per-command `cancel`/`ev_tx` onto daemon lifetime + `DaemonEventBus` Pub/Sub status fan-out, and cancelling client-scoped watches/logs/terminals on client disconnect.
3. **Correctness & Edge-Case Audit:**
   - **Critical Spec Gap Verified:** On `HEAD 2dfdb52`, `ClusterPool::active_ssh_tunnel_count()` is not yet added in `crates/clustivo-k8s/src/pool.rs` (only per-session `has_active_ssh_tunnel` exists at `pool.rs:203`), and `RealCoreBackend::StartPortForward` still ties tunnel cancellation to the calling command's `CancellationToken`.
   - **Wiring Risk to Guard:** When a client disconnects mid-`NodeDebugShell` or `PodExec`, ensure `DaemonServer` cancels the client's `ConnectionCancelToken` cleanly so ephemeral debug pods (`app.kubernetes.io/managed-by=clustivo`) are deleted on disconnect while daemon-owned port-forwards and SSH bastion tunnels stay alive.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Medium - M]` Add a `DaemonServer` integration test proving a live Port-Forward survives client #1 disconnect, stays visible in `ListPortForwards` from client #2, and tears down cleanly on `StopPortForward` or `DaemonShutdown`.
   - `[Quick Win - S]` Expose per-cluster warm-cache age and memory footprint in `DaemonStatusInfo` diagnostics for operators managing 10+ clusters.

---

### `F-19.4` — Transparent `DaemonCoreBackend`, Resilient Recovery & Windows-Safe Self-Update Coordination

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-platform/src/daemon_transport.rs:34-48` (`init_startup_exe`/`startup_exe`), `990-1064` (`is_pid_alive`, `terminate_pid`), `crates/clustivo-types/src/error.rs` (`DaemonBusy`, `DaemonBuildMismatch`).
   - Remaining Wiring Specified (`docs/research-broomie-daemon.md` §4.4): `crates/clustivo-core/build.rs` (`CLUSTIVO_CORE_BUILD_FINGERPRINT`), `crates/clustivo-core/src/daemon/client.rs` (`DaemonCoreBackend` implementing `CoreBackend`, single-flight `watch` reconnect, `RecoveryTimings` backoff + flap circuit breaker, exhaustive `is_idempotent_retryable_command` with zero wildcard arm, `2s` cancel grace, `prepare_daemon_for_self_update` + `ensure_daemon_pid_stopped`).
3. **Correctness & Edge-Case Audit:**
   - **Wiring Risk to Guard:** Remember the `spec-f20-p0.md` §3.2 & §7.2 contract: `is_idempotent_retryable_command` MUST exhaustively match all 16 new `F-20` `CoreCommand` variants with NO wildcard arm so `DeleteOrphanedResources`, `ResizePodInPlace`, `UpdatePvcVolumeAttributesClass`, `UnlockClusterTemporarily`, `RelockCluster`, and workspace mutations are NEVER auto-retried after socket dispatch!
   - **Self-Update Race to Guard:** `ApplyStagedUpdate` MUST run `prepare_daemon_for_self_update` + `ensure_daemon_pid_stopped` client-side *before* `spawn_staged_update_trampoline` so the daemon does not hold `clustivo.exe` open on Windows (`ERROR_SHARING_VIOLATION`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Enforce exhaustive matching (zero `_ =>` wildcard) in `is_idempotent_retryable_command` so every future `CoreCommand` forces an explicit compile-time retryability classification.
   - `[Medium - M]` Add a simulated daemon-kill mid-RPC integration test confirming read-only commands retry transparently while dispatched mutations return a clear non-retried error.

---

### `F-19.5` — Single-Binary CLI Entrypoints & Warm Headless Companion Reuse

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-platform/src/daemon_transport.rs:24-66` (`CLUSTIVO_NO_DAEMON_ENV`, `CLUSTIVO_DAEMON_SOCKET_ENV`, `CLUSTIVO_DAEMON_CHILD_ENV`, `is_no_daemon_env_set`, `is_daemon_child_env_set`), `crates/clustivo-gui/src/cli.rs` & `main.rs` (early CLI dispatch infrastructure already compiles in both default and `--no-default-features`).
   - Remaining Wiring Specified (`docs/research-broomie-daemon.md` §4.6): `cli.rs` flags `--daemon`, `--daemon-socket <PATH>`, `--idle-timeout <SECS>`, `--no-daemon`, and subcommand `clustivo daemon status|stop|restart [--force] [--json]`; `main.rs` calling `init_startup_exe()` and running `--daemon` before `rune::single_instance` / GPU init; warm daemon reuse in `--snapshot` / `--sanitize` (bypassing on `--kubeconfig`, `--demo`, `--no-daemon`, `--read-only`).
3. **Correctness & Edge-Case Audit:**
   - **Wiring Risk to Guard:** Ensure `clustivo --daemon` executes *before* `rune::single_instance("dev.clustivo.app")` (`main.rs:384`) so spawning the background daemon never collides with the GUI single-instance lock or initializes AppKit/Dock icons on macOS, and ensure `--daemon` writes logs to `clustivo.log` (not `stderr_only`) so daemon-side errors appear in `F-18` Error Logs!
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Support `clustivo daemon status --json` outputting `DaemonStatusInfo` verbatim so external scripts and health probes can monitor active port-forwards and MCP status without parsing human text.

---

### `F-19.6` — Desktop Daemon Status Indicator, Background Daemon Settings Card & Always Keep-Alive Policy

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/config.rs:518-522,569-570` (`daemon_enabled: true`, `daemon_keep_alive_on_close: true` with `#[serde(default = "default_true")]` + legacy TOML backward-compat test at `clustivo-types/src/lib.rs:292-293`), `crates/clustivo-i18n/src/tables.rs:1185-1225` (100% EN+VI `daemon.*` keys).
   - Remaining Wiring Specified (`docs/research-broomie-daemon.md` §4.6): `shell.rs` bottom status bar clickable Daemon/Standalone indicator, `views/settings.rs` Settings → General Background Daemon card (PID, uptime, endpoint, clients, clusters, port-forwards, SSH tunnels, MCP, Always Keep-Alive toggles, Start/Restart/Stop/Refresh), `host.rs` `Always Keep-Alive` close policy + explicit "Quit All (Stop Daemon)" action.
3. **Correctness & Edge-Case Audit:**
   - **Verified Landed Defaults:** Legacy `config.toml` files without `daemon_enabled` or `daemon_keep_alive_on_close` deserialize with both `true` (matching the locked `/grill-me` Always Keep-Alive decision in `spec-f20-p0.md` §1).
   - **Wiring Risk to Guard:** All 3 daemon control commands (`GetDaemonStatus`, `StopDaemon`, `RestartDaemon`) are already marked `is_cluster_mutation() == false` in `command.rs:899-901`; make sure Settings → General never disables Stop/Restart under `global_read_only` and wraps cleanly at `960x620` in EN + VI.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add a "Copy Socket Path" hover-to-copy button next to the daemon endpoint in Settings → General and show a clear badge when running in Standalone fallback mode (explaining why: `--demo`, `--no-daemon`, or `CLUSTIVO_NO_DAEMON=1`).

---

## Pillar 20 — Global P0 Expansion (`F-20.1`–`F-20.8`)

> **HEAD `2dfdb52` Snapshot:** Layer 0 (`clustivo-types`), Layer 0.5 (`clustivo-platform::backup`), Layer 1 Pure Analysis (`clustivo-analysis`), Layer 1 K8s API (`clustivo-k8s`), and Layer 2.5 (`clustivo-i18n`) are **all landed and unit-tested** on `2dfdb52`. Layer 2 (`clustivo-core` handlers + `SafetyGuard`) and Layer 3 (`clustivo-gui` views/modals/aliases) are queued next. Every landed file below was audited **line-by-line** to catch bugs *before* `core`/`gui` wiring begins.

### `F-20.1` — `managedFields` Field-Ownership Blame & SSA Conflict Inspector (`:blame`)

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/ops.rs` (`YamlBlameLine`, `FieldManagerSummary`, `YamlBlameReport`), `crates/clustivo-types/src/command.rs` (`ComputeYamlBlame`, `YamlBlameReady`), `crates/clustivo-analysis/src/blame.rs:1-699` (`compute_yaml_blame`), `crates/clustivo-i18n/src/tables.rs` (`blame.*` EN+VI), `crates/clustivo-analysis/tests/f20_analysis_suite.rs`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7, §9): `RealCoreBackend`/`MockCoreBackend` `ComputeYamlBlame` handler, `views/inspector.rs` Blame gutter toggle + manager filter chips + SSA Conflict card, `:blame` alias.
3. **Correctness & Edge-Case Audit (`crates/clustivo-analysis/src/blame.rs`):**
   - **BUG 1 (`crates/clustivo-analysis/src/blame.rs:554-565`):** `detect_ssa_conflict` skips every non-`Apply` entry (`if !c.entry.operation.eq_ignore_ascii_case("Apply") { continue; }`). In real Kubernetes clusters, the #1 SSA conflict is an **`Apply` manager (Argo CD / Flux / Helm SSA) colliding with an `Update` manager (HPA / `kube-controller-manager` / `kubectl edit`)** on the same leaf field (e.g. `spec.replicas`)! Ignoring `Update` co-owners misses the most common production SSA conflict.
   - **BUG 2 (`crates/clustivo-analysis/src/blame.rs:497-512`):** `matches_associative_key` requires every key in `k:{...}` to be explicitly present on `item_obj`. Kubernetes frequently emits defaulted fields in `fieldsV1` associative keys (e.g. `k:{"containerPort":80,"protocol":"TCP"}` when the Pod JSON omits `"protocol"`, or `k:{"ip":"..."}`). Missing defaulted keys cause `matches_associative_key` to return `false`, leaving port/env/volume lines unattributed!
   - **BUG 3 (`crates/clustivo-analysis/src/blame.rs:647-663`):** `yaml_scalar_str` does not escape raw `\t` or ASCII control characters inside double-quoted strings, and does not quote YAML 1.1/1.2 special literals (`"y"`, `"n"`, `".inf"`, `"-.inf"`, `".nan"`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Flag a conflict in `detect_ssa_conflict` whenever **at least one** `Apply` manager and **any other** manager (`Apply` or `Update`) co-own the same leaf path, and allow defaulted `"protocol": "TCP"` matching in `matches_associative_key`.
   - `[Quick Win - S]` Add a 1-click "Copy `kubectl` / SSA Conflict Explanation" button in the Inspector SSA Conflict card showing which two managers own the conflicting path and when each last wrote it.

---

### `F-20.2` — 20+ Kind Orphaned & Unused Resource Sweeper (`:kor` / `:orphans`)

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/sanitizer.rs` (`OrphanedResourceEntry`, `OrphanSweepReport`, `OrphanDeleteResult`), `crates/clustivo-types/src/command.rs` (`ScanOrphanedResources`, `DeleteOrphanedResources`), `crates/clustivo-platform/src/backup.rs:1-567` (`write_orphan_backup_bundle`, `0o600`, `O_NOFOLLOW`, 50-bundle retention), `crates/clustivo-platform/src/paths.rs:201` (`orphan_backups_dir`), `crates/clustivo-analysis/src/orphans.rs:1-1436` (`scan_orphaned_resources` across 25 kinds), `crates/clustivo-i18n/src/tables.rs` (`orphans.*`), `crates/clustivo-analysis/tests/f20_analysis_suite.rs`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7.1, §9): `SafetyGuard` backup-first abort-on-failure + Prod typed confirmation + `audit_log` entry in `clustivo-core`, `ActiveView::Orphans` + `:kor`/`:orphans` in `clustivo-gui`.
3. **Correctness & Edge-Case Audit (`orphans.rs` & `backup.rs`):**
   - **CRITICAL BUG 1 (`crates/clustivo-analysis/src/orphans.rs:505-525`):** Rule #24 flags any `CustomResourceDefinition` whose `spec.names.kind` is absent from `ctx.present_resource_kinds` as an orphan (`"CustomResourceDefinition '...' has 0 instances in snapshot"`). Because `ClusterSnapshot` only caches kinds that were explicitly watched/loaded, **every CRD in the cluster (Argo CD, cert-manager, Prometheus, Gateway API!) is falsely flagged as an orphan** in a partial snapshot! Deleting a CRD destroys every CR instance cluster-wide.
   - **BUG 2 (`crates/clustivo-analysis/src/orphans.rs:146-164`):** A selector-less `Service` (e.g., headless external database backed by manual `Endpoints` / `EndpointSlice`) has `extract_workload_selector == None`. If `Endpoints`/`EndpointSlice` were not loaded into `snapshot`, `ctx.services_with_ready_endpoints` is empty and the live database Service is falsely flagged as an orphan.
   - **BUG 3 (`crates/clustivo-analysis/src/orphans.rs:199-214,1360-1384`):** `extract_httproute_backend_services` ignores non-Service `backendRefs` (e.g. `ServiceImport`, `Bucket`) and ignores `RequestRedirect` / `DirectResponse` rules (which legitimately have zero `backendRefs`), falsely flagging valid redirect or multi-cluster `HTTPRoute`s as orphans.
   - **BUG 4 (`crates/clustivo-platform/src/backup.rs:212-221`):** `parse_orphan_filename_order` requires a `>= 10`-digit timestamp before `-NN` to recognize collision suffixes (works for real epoch-ms timestamps, fails for short timestamps in synthetic tests if colliding).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Remove or gate CRD orphan flagging behind an explicit `verified_zero_instance_crds: &HashSet<String>` (never infer 0 instances from an unwatched snapshot), skip selector-less Services when neither `Endpoints` nor `EndpointSlice` exist in `snapshot`, and skip `HTTPRoute`s with `RequestRedirect` filters or non-Service `backendRefs`.
   - `[Medium - M]` In `DeleteOrphanedResources` (`clustivo-core`), strip `status`/`uid`/`resourceVersion`/`managedFields` (`Neat` YAML) before calling `write_orphan_backup_bundle` so the auto-saved YAML backup can be re-applied directly via `kubectl apply -f <backup.yaml>` to undo an accidental sweep.

---

### `F-20.3` — Universal Policy Reports Hub (`wgpolicyk8s.io/v1alpha2`) & `MutatingAdmissionPolicy`

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/intelligence.rs` (`PolicyReportResult`, `PolicyReportFinding`, `PolicyReportSummary`, `WebhookKind::{MutatingAdmissionPolicy,MutatingAdmissionPolicyBinding}`), `crates/clustivo-analysis/src/policy_reports.rs:1-507` (`parse_policy_reports`, `index_policy_findings_by_target`), `crates/clustivo-analysis/src/webhooks.rs:120-160,545-775` (`audit_mutating_admission_policy`, `audit_mutating_admission_policy_binding`), `crates/clustivo-k8s/src/webhooks.rs:146-320` (`fetch_admission_webhooks`, `fetch_policy_reports`), `crates/clustivo-k8s/src/discovery.rs:529-530` (`map`, `mapb` short names), `crates/clustivo-gui/src/views/table.rs:1435-1436`, `crates/clustivo-k8s/tests/f20_k8s_integration.rs:389-655`, `crates/clustivo-analysis/tests/f20_analysis_suite.rs:978-1260`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7, §9): L2 `InspectPolicyReports`, L3 `ActiveView::PolicyReports` (`:policies`/`:policyreports`) and Inspector Drawer inline violation badges.
3. **Correctness & Edge-Case Audit (`policy_reports.rs`, `analysis/webhooks.rs`, `k8s/webhooks.rs`):**
   - **BUG 1 (`crates/clustivo-k8s/src/webhooks.rs:212-254`):** `fetch_policy_reports` hardcodes **only** `"v1alpha2"` for `wgpolicyk8s.io` `PolicyReport` and `ClusterPolicyReport` — even though `policy_reports.rs:3` documents `v1beta1` support and Kyverno 1.12+ / Policy Reporter clusters often serve `wgpolicyk8s.io/v1beta1`! Should check `DiscoveryCache` preferred version or fall back `v1beta1` → `v1alpha2`.
   - **BUG 2 (`crates/clustivo-analysis/src/policy_reports.rs:212`):** `SnapshotObjectLookup::resolve` synthesizes `plural: format!("{}s", kind.to_ascii_lowercase())`, producing invalid K8s API plurals (`"ingresss"`, `"networkpolicys"`, `"storageclasss"`) for targets absent from `snapshot`.
   - **BUG 3 (`crates/clustivo-k8s/src/webhooks.rs:150,173`):** `list_admission_resource_with_fallback` only tries `&["v1beta1", "v1alpha1"]` for `MutatingAdmissionPolicy`/`Binding` — missing `"v1"` at the front for future Kubernetes GA.
   - **BUG 4 (`crates/clustivo-k8s/src/webhooks.rs:285` + `policy_reports.rs:340`):** When `namespace: Some("prod")` is requested, cluster-scoped `ClusterPolicyReport` and Gatekeeper `Constraint` `status.violations` are returned unfiltered across all namespaces instead of filtering findings whose `target.namespace` doesn't match `ns_scope`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add `v1beta1` → `v1alpha2` fallback (or `DiscoveryCache` lookup) in `fetch_policy_reports`, prepend `"v1"` for `MutatingAdmissionPolicy`, add a shared K8s pluralizer helper (`Ingress -> ingresses`, `*y -> *ies`, `*s -> *es`), and filter findings by `namespace` when scoped.
   - `[Quick Win - S]` Export `PolicyReportSummary` findings directly to SARIF 2.1.0 (reusing `F-13.7` SARIF formatter) for DevSecOps CI ingestion.

---

### `F-20.4` — Agentless Attack Path & Toxic Combination Graph Analyzer + DevSec Map Overlay

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/intelligence.rs` (`AttackPathRiskTag`, `AttackPathChain`, `AttackPathReport`), `crates/clustivo-types/src/topology.rs` (`TopologyOverlayMode::{Standard,DevSecAttackSurface}`), `crates/clustivo-analysis/src/attack_paths.rs:1-999` (`canonical_attack_object_key`, `analyze_attack_paths`), `crates/clustivo-i18n/src/tables.rs` (`attack_paths.*`), `crates/clustivo-analysis/tests/f20_analysis_suite.rs`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7, §9): L2 `AnalyzeAttackPaths`, L3 `ActiveView::AttackPaths` (`:attackpaths`) and `views/topology.rs` DevSec Overlay toggle.
3. **Correctness & Edge-Case Audit (`crates/clustivo-analysis/src/attack_paths.rs`):**
   - **BUG 1 (`crates/clustivo-analysis/src/attack_paths.rs:804-815`):** `compute_egress_restricted_set` iterates `reachability.cells` and marks `src_name` as egress-restricted whenever `!cell.policies.is_empty() || matches!(cell.verdict, Deny | Partial)`. Because an **Ingress-only** `NetworkPolicy` on destination workload `B` causes cell `(A -> B)` to have `verdict = Deny` and non-empty `cell.policies`, this **falsely marks source workload `A` as having an Egress NetworkPolicy**!
   - **BUG 2 (`crates/clustivo-analysis/src/attack_paths.rs:213-220,479-520`):** `augment_snapshot_adjacency` builds `Ingress -> Service` and `HTTPRoute -> Service` edges, **but never adds `Gateway -> HTTPRoute` (`spec.parentRefs`) edges**, leaving `Gateway` entrypoints disconnected unless already wired in `topology.edges`, while simultaneously marking every `HTTPRoute` as `PublicEntrypoint` even if bound to a private internal `Gateway`.
   - **BUG 3 (`crates/clustivo-analysis/src/attack_paths.rs:347-349`):** `automount_disabled` only checks `Pod.spec.automountServiceAccountToken == false` and ignores `ServiceAccount.automountServiceAccountToken == false` (which disables token mounting in Kubernetes whenever the Pod omits the field), generating false-positive RBAC escalation chains.
   - **BUG 4 (`crates/clustivo-analysis/src/attack_paths.rs:283-294` & `828-844`):** (a) `compute_egress_restricted_set` only checks standard `NetworkPolicy` and ignores `CiliumNetworkPolicy` / `CiliumClusterwideNetworkPolicy` egress rules; (b) `controller_child_pods` matches solely by label selector without checking `ownerReferences`, so a standalone privileged Pod matching a Deployment's labels gets suppressed by `pods_covered_by_controller`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Fix all 4 accuracy bugs in `attack_paths.rs`: restrict `compute_egress_restricted_set` to actual Egress `NetworkPolicy` + `CiliumNetworkPolicy` / `CiliumClusterwideNetworkPolicy` specs, wire `Gateway -> HTTPRoute` via `parentRefs`, check `ServiceAccount.automountServiceAccountToken`, and verify `ownerReferences` before suppressing standalone Pods.
   - `[Medium - M]` Add "Blast Radius Simulation" click-through from any `AttackPathChain` directly into the Topology Canvas with `DevSecAttackSurface` overlay active and the chain's hops highlighted.

---

### `F-20.5` — Kubernetes 1.33–1.35 Native Primitives: In-Place Pod Resize (`pods/resize`), Native Sidecars, `VolumeAttributesClass` & `ServiceCIDR`

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/ops.rs` (`ContainerResizePolicy`, `PodContainerResizeSpec`, `PodResizePreview`, `PodResizeStatus`), `crates/clustivo-types/src/resource.rs` (`ContainerRoleKind`), `crates/clustivo-analysis/src/triage.rs:32-160` (`classify_container_role`, `PodResizePending`/`PodResizeInProgress`/`status.resize`), `crates/clustivo-analysis/src/rightsizing.rs:556-650` (`classify_pod_containers`, `extract_pod_resize_status`), `crates/clustivo-k8s/src/mutations.rs:798-1360` (`preview_pod_resize`, `apply_pod_resize`, `update_pvc_volume_attributes_class`), `crates/clustivo-k8s/src/discovery.rs:541-615` (`list_volume_attributes_classes`, `list_service_cidrs`, `list_ip_addresses`), `crates/clustivo-k8s/tests/f20_k8s_integration.rs:51-388`, `crates/clustivo-analysis/tests/f20_analysis_suite.rs:1527-1600`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7.1, §9): L2 `SafetyGuard` mandatory `--dry-run=server` + Prod typed Pod name confirmation + SQLite audit log + `PreviewResizePodInPlace`/`ResizePodInPlace`/`UpdatePvcVolumeAttributesClass`, L3 Pod Resize modal, `Sidecar` badge, and Storage/Networking sidebar items for `VolumeAttributesClass` & `ServiceCIDR`.
3. **Correctness & Edge-Case Audit (`mutations.rs`, `discovery.rs`, `triage.rs`, `rightsizing.rs`):**
   - **CRITICAL BUG 1 (`crates/clustivo-k8s/src/mutations.rs:1215-1225`):** `is_pod_resize_unsupported_message` treats any `HTTP 422` message containing `"immutable"` or `"pod updates may not change"` as `supported: false` ("Requires Kubernetes >= 1.33 with InPlacePodVerticalScaling enabled"). On Kubernetes 1.35 *with* `InPlacePodVerticalScaling` GA, attempting an invalid resize (such as changing a Pod's QoS class or resizing an immutable field) returns `422` containing `"immutable"` / `"pod updates may not change"`, which gets **misreported to the user as an unsupported cluster** instead of surfacing the real K8s validation error!
   - **CRITICAL BUG 2 (`crates/clustivo-k8s/src/mutations.rs:942`):** `update_pvc_volume_attributes_class` validates `volumeAttributesClassName` with `validate_rfc1123_dns_label` (max 63 chars, **no dots `.` allowed**) instead of `validate_rfc1123_dns_subdomain` (max 253 chars, dots allowed per K8s `storage.k8s.io/v1` `VolumeAttributesClass` metadata spec). Real-world VAC names like `ebs.csi.aws.com-gp3-high` or `gold.tier.v1` are **rejected client-side**!
   - **BUG 3 (`crates/clustivo-analysis/src/rightsizing.rs:625-645`):** `clustivo_analysis::extract_pod_resize_status` only reads `status.containerStatuses` and **omits `status.initContainerStatuses`** (whereas `clustivo-k8s/src/mutations.rs:1304` correctly reads both!). Native sidecars (`initContainers` with `restartPolicy: Always`) support in-place resize in K8s 1.33–1.35, so their `allocatedResources` are silently lost in `clustivo-analysis`.
   - **Minor Gap 4 (`crates/clustivo-k8s/src/mutations.rs:1013-1075`):** `validate_pod_container_resizes` checks quantity syntax but does not pre-validate `cpu_request <= cpu_limit` or `memory_request <= memory_limit` client-side (server rejects with 422, though client-side feedback is cleaner).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Fix all 3 bugs immediately: narrow `is_pod_resize_unsupported_message` to genuine feature-gate/subresource messages, switch `mutations.rs:942` to `validate_rfc1123_dns_subdomain`, and read `status.initContainerStatuses` in `rightsizing.rs:625`.
   - `[Quick Win - S]` Add client-side `request <= limit` validation and QoS-class change detection (`Guaranteed` requires `request == limit` for CPU+Memory) inside `preview_pod_resize` so operators get immediate actionable warnings before submitting to the API server.

---

### `F-20.6` — Pod Startup Latency Waterfall Timeline & Alert/Event Incident Correlation

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/sanitizer.rs` (`PodStartupPhase`, `PodStartupWaterfall`), `crates/clustivo-types/src/topology.rs` (`CorrelatedIncident`), `crates/clustivo-analysis/src/startup_waterfall.rs:1-509` (`compute_pod_startup_waterfall`), `crates/clustivo-analysis/src/incidents.rs:1-719` (`build_correlated_incidents`, `INCIDENT_CORRELATION_WINDOW_MS = 10 min`), `crates/clustivo-i18n/src/tables.rs` (`waterfall.*`, `incidents.*`), `crates/clustivo-analysis/tests/f20_analysis_suite.rs`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7, §9): L2 `ComputePodStartupWaterfall` / `BuildIncidents`, L3 Pod Inspector Drawer Startup Waterfall bars + top of `ActiveView::Pulse` & Events Incidents Rollup.
3. **Correctness & Edge-Case Audit (`startup_waterfall.rs` & `incidents.rs`):**
   - **CRITICAL BUG 1 (`crates/clustivo-analysis/src/startup_waterfall.rs:394-419`):** `event_matches_pod` only inspects `ev.get("involvedObject")` (`core/v1` Event) and returns **`true` whenever `involvedObject` is missing**! Modern `events.k8s.io/v1` Events use `regarding` instead of `involvedObject`, so passing a namespace's `events.k8s.io/v1` list leaks **every other Pod's `Pulling`/`Pulled`/`Scheduled`/`Unhealthy` events** into the target Pod's startup waterfall!
   - **CRITICAL BUG 2 (`crates/clustivo-analysis/src/incidents.rs:509-545`):** `resolve_event_target` has the exact same omission — it reads only `ev.get("involvedObject")` and never falls back to `ev.get("regarding")`. Every `events.k8s.io/v1` Warning event therefore resolves to a synthetic `Event/<ns>/<name>` key instead of the real `Pod`/`Deployment`/`Node`, **completely breaking topology incident correlation for `events.k8s.io/v1` events**.
   - **BUG 3 (`crates/clustivo-analysis/src/incidents.rs:495-506` & `startup_waterfall.rs:422-433`):** Neither timestamp extractor checks `series.lastObservedTime` (`events.k8s.io/v1` series events). An active Warning series that first fired 20 minutes ago and is still firing *now* has `eventTime < window_start` and is **silently dropped** from `build_correlated_incidents`!
   - **BUG 4 (`crates/clustivo-analysis/src/incidents.rs:226-277`):** `directed_edges` mixes opposite edge polarities: `topology.edges` inserts `(Deployment -> Pod)` and `(Service -> Pod)` (giving `Pod` high indegree), while snapshot augmentation lines 255 & 273 insert `(Pod -> Deployment)` and `(Pod -> Node)` (giving `Deployment`/`Node` high indegree). As a result, a leaf `Pod` with 5 incoming ConfigMap/Secret/PVC/Service topology edges can outrank its failing `Node` or `Deployment` as `root_candidate`!
   - **BUG 5 (`crates/clustivo-analysis/src/startup_waterfall.rs:487-501`):** `extract_main_container_span` uses `state.running.startedAt`, which on a restarted container (`restartCount > 0`) reflects the *latest restart* (potentially hours after creation), wildly inflating `ContainerStart` and `total_duration_ms`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add a shared `event_target_obj(ev)` helper checking `regarding` || `involvedObject` and check `series.lastObservedTime` first in `incidents.rs`, normalize `directed_edges` direction consistently (`child -> dependency/owner/node`), and prefer `lastState.terminated.startedAt` / `Pulled`+`Started` event timestamps when `restartCount > 0` in `startup_waterfall.rs`.
   - `[Medium - M]` Persist correlated incident snapshots alongside `F-11.8` Change Timeline in SQLite so post-mortem views retain incident root-cause rollups after K8s's 1-hour Event TTL expires.

---

### `F-20.7` — Dedicated `df-pv` Storage & PVC Disk-Free Capacity Dashboard (with 1-Click Resize)

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/metrics.rs` (`PvcDiskUsageRow`), `crates/clustivo-types/src/command.rs` (`ComputePvcDiskUsage`, `PvcDiskUsageReady`), `crates/clustivo-analysis/src/capacity.rs:819-1087` (`compute_pvc_disk_usage`), `crates/clustivo-k8s/src/metrics.rs:433-455,1018-1140` (`fetch_kubelet_stats_summary`, `fetch_prometheus_volume_stats`, `parse_prometheus_volume_stats`), `crates/clustivo-i18n/src/tables.rs` (`dfpv.*`), `crates/clustivo-analysis/tests/f20_analysis_suite.rs:1935-2120`, `crates/clustivo-k8s/tests/f20_k8s_integration.rs`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7, §9): L2 `ComputePvcDiskUsage` orchestrating kubelet stats + Prometheus fallback, L3 `ActiveView::VolumeUsage` (`:dfpv`) with amber >=80% / red >=90% bars + 1-click Safe PVC Resize (`F-05.2`).
3. **Correctness & Edge-Case Audit (`capacity.rs` & `k8s/metrics.rs`):**
   - **BUG 1 (`crates/clustivo-k8s/src/metrics.rs:1020-1039`):** (a) `fetch_prometheus_volume_stats` executes its 4 PromQL queries **sequentially** (4× network RTT latency) instead of concurrently via `tokio::try_join!`; (b) it only accepts in-cluster `DiscoveredPrometheusService` via K8s Service Proxy — there is **no `ExternalPrometheusClient` overload**, so clusters backed by external Prometheus / Grafana Mimir / Thanos (`F-10.4`) get zero Prometheus fallback for `df-pv`!
   - **GAP 2 (`crates/clustivo-analysis/src/capacity.rs:990`):** Rows populated from kubelet `nodes/proxy/stats/summary` are tagged `source: MetricsSourceKind::MetricsServer`, which is semantically inaccurate (Metrics Server does not expose PVC byte/inode usage).
   - **BUG 3 (`crates/clustivo-analysis/src/capacity.rs:882-889`):** `kubelet_by_pvc.entry(...).or_insert(...)` keeps the first encountered node/pod entry for an `RWX` PVC mounted across multiple Pods/Nodes instead of selecting the entry with the highest `used_bytes` / non-zero `capacity_bytes`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Parallelize `fetch_prometheus_volume_stats` with `tokio::try_join!`, add an `ExternalPrometheusClient::fetch_volume_stats` method, and pick max `used_bytes` on duplicate `RWX` kubelet entries in `capacity.rs`.
   - `[Quick Win - S]` Add `MetricsSourceKind::KubeletStats` (or distinct UI badge `"Kubelet"` vs `"Prometheus"` vs `"PVC Spec"`) and surface days-to-full linear projection when historical Prometheus data is available.

---

### `F-20.8` — Saved Multi-Cluster Workspaces, Cross-Cluster Global Search (`:find`) & Time-Boxed Break-Glass Prod Unlock

1. **Status Verdict:** `IN PROGRESS (LAYERS LANDED — REMAINING WIRING SPECIFIED)`
2. **End-to-End Code Trace (`file:line`):**
   - Landed on `HEAD 2dfdb52`: `crates/clustivo-types/src/config.rs` (`ClusterWorkspaceDef`, `AppConfig.cluster_workspaces`, `BreakGlassDuration::{Minutes5,Minutes15,Minutes30}`, `BreakGlassUnlockState`), `crates/clustivo-types/src/ops.rs` (`GlobalSearchQuery`, `GlobalSearchHit`), `crates/clustivo-types/src/command.rs` (`SaveClusterWorkspace`, `DeleteClusterWorkspace`, `GlobalSearchAcrossClusters`, `UnlockClusterTemporarily`, `RelockCluster` + paired events), `crates/clustivo-analysis/src/sweep.rs:1199-1483` (`global_search_snapshots`), `crates/clustivo-i18n/src/tables.rs` (`workspace.*`, `global_search.*`, `break_glass.*`), `crates/clustivo-analysis/tests/f20_analysis_suite.rs:2123-2250`.
   - Remaining Wiring Specified (`spec-f20-p0.md` §7.1, §9): L2 `SafetyGuard::is_effective_read_only_with_break_glass` (never bypassing `global_read_only`, typed cluster name confirmation, server-side expiry timer + inline deadline check, dual `"break_glass_unlock"` / `"break_glass_relock"` SQLite `audit_log` writes, workspace CRUD, `GlobalSearchAcrossClusters`) and L3 Hotbar workspace switcher chips, `Cmd/Ctrl+Shift+F` (`:find`) modal, and toolbar Break-Glass countdown pill (`Unlocked MM:SS · Re-lock`).
3. **Correctness & Edge-Case Audit (`crates/clustivo-analysis/src/sweep.rs` vs `crates/clustivo-types/src/filter.rs`):**
   - **CRITICAL BUG 1 (`crates/clustivo-analysis/src/sweep.rs:1228-1240,1460-1482` vs `crates/clustivo-types/src/filter.rs:455-505`):** `is_known_filter_column` returns `true` for `"image"`, `"label"`, `"labels"`, `"annotation"`, and `"annotations"`. Because `ColumnFilterExpr::evaluate` (`filter.rs:455-505`) has **no match arm** for bare `"image"`, `"labels"`, or `"annotations"` columns (only `label.<key>` and `annotation.<key>`!), typing `image : nginx` or `labels : prod` in `:find` skips `match_record_substring` and delegates to `ColumnFilterExpr::evaluate`, **silently returning 0 hits**!
   - **CRITICAL BUG 2 (`crates/clustivo-analysis/src/sweep.rs:1460-1482`):** Conversely, `is_known_filter_column` returns **`false`** for `"label.app"` or `"annotation.owner"` because it matches exact strings without checking `starts_with("label.")` / `starts_with("labels.")` / `starts_with("annotation.")` / `starts_with("annotations.")`! So `label.app = api` is misrouted to `match_record_substring(rec, "label.app = api")`, **also silently returning 0 hits**!
   - **Minor Gap 3 (`crates/clustivo-analysis/src/sweep.rs:1230-1245`):** Compound queries combining a DSL predicate with an image tag containing `:` (e.g. `status=Running AND acme/api:v2`) parse `acme/api:v2` as an unknown-column predicate inside `ColumnFilterExpr::And(...)`, which misses the top-level `Predicate` fallback arm.
   - **Safety Wiring Check for Wave 3:** Verify `UnlockClusterTemporarily` rejects `global_read_only == true` unconditionally, validates `confirmation_name` case-sensitively against cluster display name or `cluster_id`, enforces expiry directly inside `SafetyGuard` (never trusting UI timers), and writes both unlock and relock (manual and expired) records to `audit_log`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add `"image"` support (checking `containers`/`initContainers`/`ephemeralContainers` images) and bare `"labels"`/`"annotations"` search directly into `clustivo-types/src/filter.rs`, and update `sweep.rs::is_known_filter_column` to accept `label.*`/`labels.*`/`annotation.*`/`annotations.*` prefixes.
   - `[Quick Win - S]` In the Break-Glass Unlock dialog, require an optional-or-recommended short incident/ticket reason (defaulting to SQLite `audit_log` metadata) and emit an OS/in-app warning toast 60 seconds before auto-relock expires.
