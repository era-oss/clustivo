# AGENTS.md

Engineering contract for coding agents working in Clustivo.

## Architecture & Layering Invariants

Read `docs/ARCHITECTURE.md` and `docs/FEATURES.md` before changing crate boundaries:

- **Strict 9-Crate Acyclic DAG**:
  - Layer 0: `clustivo-types` (pure DTOs, `Quantity`, `ColumnFilterExpr`, `CoreCommand`/`CoreEvent`; zero `tokio`, `kube`, `rusqlite`, `rune`).
  - Layer 0.5: `clustivo-platform` (`StandardPaths` + `CLUSTIVO_HOME`, `KeychainBackend`, SQLite WAL + atomic TOML `LocalStore`, OS process helpers).
  - Layer 1: `clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`. Layer 1 crates **must never** depend on each other or on `clustivo-core`. `clustivo-analysis` must stay 100% pure in-memory (zero `tokio`/I/O).
  - Layer 2: `clustivo-core` (`CoreBackend`, `RealCoreBackend`, `MockCoreBackend`, `SafetyGuard`; zero `rune`, `rune-kit`, `clustivo-i18n`).
  - Layer 2.5: `clustivo-i18n` (depends solely on `clustivo-types`; zero UI deps; 100% locale key parity).
  - Layer 3: `clustivo-gui` (Rune + `rune-kit` desktop app; optional `rune-ui` default feature; sole binary crate enabling `k8s-openapi/v1_34` and installing `rustls::crypto::aws_lc_rs::default_provider()`).
- **Zero-Telemetry, Local-First Posture**: Never add mandatory login, telemetry/analytics calls, required in-cluster agents, or silent kubeconfig mutations.
- **SafetyGuard**: Never bypass read-only locks (`global_read_only` or per-cluster `read_only`) or production confirmation gates.
- **Dependency Approval**: Always ask the user for explicit confirmation before adding any new external crate/library to `Cargo.toml` or `Cargo.lock` (state the crate name, purpose, alternatives already in the workspace, and trade-offs such as compile time, binary size, TLS/C-toolchain impact, and supply-chain surface).

## Verification Gates

Run via `mise exec -- ...` (after `mise trust`):

```bash
mise exec -- cargo fmt --all -- --check
mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings
mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler
mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler
```

## Cross-Platform & GUI Rules

- Keep `#[cfg(target_os = ...)]` / `#[cfg(windows)]` / `#[cfg(unix)]` blocks minimal (FFI, syscalls, process flags only). Never interpolate `Path::display()` directly into raw JSON/TOML strings in tests.
- Always set `CREATE_NO_WINDOW` (`0x0800_0000`) when spawning child CLI/exec processes on Windows (`clustivo_platform::process::command_no_window`).
- Never use bare `std::thread::sleep` for readiness ordering in tests; synchronize via channels/`Notify` or bounded polling loops.
- In narrow panes (`960x620`) and across macOS SF Pro / Windows Segoe UI metrics, text nodes must either wrap (`.wrap().w_full().min_w(0.0)`) or truncate (`.truncate().shrink().min_w(0.0)`), and pill/chip bars must wrap (`.flex_wrap().shrink().min_w(0.0)`).
- Keep table column expansion and Inspector section defaults uniform across all resource kinds: content-bearing table columns must use `components::auto_flex_col` (reserve `compact_fixed_col` strictly for atomic checkboxes, counters, durations, and action strips), and Inspector collapsible sections must use `components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED` (`true`).
- Shard combinatorial GUI layout audit tests into focused parallel-safe tests so each finishes well under `30s`.
