# Clustivo Tech Stack & Rune GUI Reference

> Derived from the read-only reference codebase `/home/oo00spy00oo/Work/Sources/broomie` (Broomie v2.1.0) and verified against the local development environment.
> Intended as an actionable scaffolding and architecture guide for **Clustivo** (`/home/oo00spy00oo/Work/Sources/clustivo`).

---

## Table of Contents

1. [Exact Toolchain & Workspace Root Configuration](#1-exact-toolchain--workspace-root-configuration)
2. [Exact Rune GUI Dependency & Feature Matrix](#2-exact-rune-gui-dependency--feature-matrix)
3. [Workspace Architecture & Crate Layering Pattern](#3-workspace-architecture--crate-layering-pattern)
4. [Rune Application Lifecycle & Async Bridging](#4-rune-application-lifecycle--async-bridging)
5. [Design System, Theming, Typography & Icons](#5-design-system-theming-typography--icons)
6. [Layout, Widgets & Clustivo-Relevant UI Patterns](#6-layout-widgets--clustivo-relevant-ui-patterns)
7. [Keyboard Shortcuts, i18n & Config Persistence](#7-keyboard-shortcuts-i18n--config-persistence)
8. [Cross-Platform Specifics (Linux, macOS, Windows)](#8-cross-platform-specifics-linux-macos-windows)
9. [Headless Testing, Visual Audits & Quality Gates](#9-headless-testing-visual-audits--quality-gates)
10. [Packaging, Distribution & CI/CD](#10-packaging-distribution--cicd)
11. [Local Development Environment Audit](#11-local-development-environment-audit)

---

## 1. Exact Toolchain & Workspace Root Configuration

Broomie pins **Rust Edition 2024**, Cargo **`resolver = "3"`**, and **`rust-version = "1.100"`** (toolchain `1.100.1`).

### 1.1 `rust-toolchain.toml`

```toml
[toolchain]
channel = "1.100.1"
components = ["clippy", "rustfmt"]
```

### 1.2 Root `Cargo.toml` (Skeleton for Clustivo)

Key conventions from Broomie's root `Cargo.toml`:
- All dependency versions are centralized in `[workspace.dependencies]` and inherited via `{ workspace = true }`.
- Strict `[workspace.lints]` are inherited by every crate via `[lints] workspace = true`.
- `[patch.crates-io]` **must** live in the workspace root `Cargo.toml` at the exact same git `rev` as `rune` and `rune-kit` (Cargo does not inherit `[patch.crates-io]` from dependencies).
- `[profile.dev]` uses `debug = "line-tables-only"` with `debug = 0` for external crates to keep link times fast and binaries small.

```toml
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
license = "GPL-3.0-only" # or chosen Clustivo license

[workspace.lints.rust]
unsafe_op_in_unsafe_fn = "deny"
unused_must_use = "deny"

[workspace.lints.clippy]
await_holding_lock = "deny"
dbg_macro = "deny"
let_underscore_must_use = "deny"
todo = "warn"
unwrap_used = "warn"
expect_used = "warn"
undocumented_unsafe_blocks = "deny"

[workspace.dependencies]
# Serialization & config
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
toml = "1.2.3"
directories = "6.0.0"

# Async & concurrency
tokio = { version = "1.54.2", default-features = false }
tokio-util = "0.7.20"
async-trait = "0.1.92"
futures-util = "0.3.34"

# Errors & observability
tracing = "0.1.45"
tracing-subscriber = { version = "0.3.24", features = ["env-filter", "fmt"] }
thiserror = "2.0.21"
miette = "7.6.0"

# Dates, secrets, images
chrono = { version = "0.4.46", features = ["serde"] }
zeroize = "1.9.2"
image = { version = "0.25.10", default-features = false, features = [
  "png", "jpeg", "webp", "gif", "bmp", "tiff",
] }

# GUI (Rune)
rune = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4", default-features = false }
rune-kit = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4", default-features = false }
winresource = "0.1.34"

# Dev / test
proptest = { version = "1.12.0", default-features = false, features = ["std"] }
tempfile = "3.27.0"

# REQUIRED in workspace root at the EXACT same `rev` and `git` URL as `rune`/`rune-kit`
[patch.crates-io]
winit = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
sctk-adwaita = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
parley_engine = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
wgpu-hal = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
naga = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
accesskit_windows = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
accesskit_macos = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
accesskit_atspi_common = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }
accesskit_unix = { git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4" }

[profile.dev]
debug = "line-tables-only"

[profile.dev.package."*"]
debug = 0

[profile.release]
strip = "symbols"

[profile.dist]
inherits = "release"
lto = "thin"
strip = "symbols"
codegen-units = 1
```

### 1.3 `.cargo/config.toml` (Critical for Windows MSVC!)

Rune's deep declarative `El` view trees can overflow Windows' default 1 MiB thread stack during debug builds. Broomie sets an 8 MiB stack on Windows MSVC targets:

```toml
[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "link-arg=/STACK:8388608"]

[target.aarch64-pc-windows-msvc]
rustflags = ["-C", "link-arg=/STACK:8388608"]
```

### 1.4 Formatting, Linting & Supply-Chain Configs

- **`rustfmt.toml`**:
  ```toml
  edition = "2024"
  max_width = 100
  tab_spaces = 4
  newline_style = "Unix"
  use_small_heuristics = "Default"
  reorder_imports = true
  reorder_modules = true
  ```
- **`clippy.toml`**:
  ```toml
  allow-unwrap-in-tests = true
  allow-expect-in-tests = true
  too-many-arguments-threshold = 8
  cognitive-complexity-threshold = 30
  ```
- **`deny.toml`**:
  ```toml
  [graph]
  all-features = true

  [advisories]
  unmaintained = "workspace"
  unsound = "all"
  ignore = [
    # Transitive dependency of `rune` as well as workspace crates.
    { id = "RUSTSEC-2026-0543", reason = "Informational unmaintained advisory for chrono 0.4.x (zero CVE); required by transitive rune deps." },
  ]

  [licenses]
  allow = [
    "GPL-3.0-only", "MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unicode-3.0", "Zlib",
    "MPL-2.0", "CC0-1.0", "BSL-1.0", "Unlicense", "0BSD", "CDLA-Permissive-2.0",
  ]

  [bans]
  multiple-versions = "warn"
  wildcards = "deny"
  allow-wildcard-paths = true

  [sources]
  unknown-registry = "deny"
  unknown-git = "deny"
  allow-git = ["https://github.com/anomalyco/rune"]
  ```
- **`.config/nextest.toml`**:
  - Defines `[profile.ci]` with `fail-fast = false`, `failure-output = "immediate-final"`, `slow-timeout = { period = "60s", terminate-after = 3 }`, `status-level = "pass"`, `final-status-level = "slow"`.
  - Uses `[test-groups]` (`max-threads = 1` or `2`) for heavy E2E / live-probe tests, and `threads-required = "num-cpus"` for performance benchmark binaries.
- **`mise.toml`**:
  - Pins `rust = "1.100.1"`, `cargo:cargo-nextest = "0.9.154"`, `cargo:cargo-deny = "0.22.3"`, `cargo:cargo-audit = "0.23.0"`, `cargo:cargo-machete = "0.10.1"`, `cargo:cargo-dist = "0.34.0"`, `cargo:typos-cli = "1.53.0"`, `cargo:bacon = "3.27.0"`, `taplo = "0.10.0"`, `zig = "0.17.1"`, `just = "1.59.0"`, `git-cliff = "2.14.2"`, `lefthook = "2.3.3"`, `shellcheck = "0.12.0"`, `minisign = "2.0.1"`, `aqua:rhysd/actionlint = "1.7.12"`.
  - Sets `RUST_BACKTRACE = "1"` and `RUST_LOG = "<app>=debug"`.
- **`lefthook.yml`**:
  - `pre-commit`: runs `mise run verify` (`NEXTEST_SHOW_PROGRESS: counter`).
  - `pre-push`: runs `mise run audit:update-db`, then `mise run verify -- --reuse-verified-tree` (reuses a verified Git tree stamp within 24h on a clean tree while still running fresh `cargo audit`).
  - `post-merge`: runs `mise install` and `mise run deps`.

---

## 2. Exact Rune GUI Dependency & Feature Matrix

### 2.1 Source & Pinning

- **Repository**: `https://github.com/anomalyco/rune` (MIT license, pre-release, pin immutable `dev` commit SHA)
- **Pinned Revision**: `18266e2165cdf532dfdec35de9068624e33abec4`
- **Local Cargo Cache**: Already checked out on this machine at `/home/oo00spy00oo/.cargo/git/checkouts/rune-c9b805e9ed8a3730/18266e2/` (zero-network resolution if Cargo cache is warm).
- **Crates used**: `rune` (core engine: `wgpu`, `winit`, Taffy layout, Parley text, analytic springs, AccessKit, headless `Runtime`, `CpuPainter`) and `rune-kit` (high-level themed component library built on `Kit` tokens).

### 2.2 GUI Crate `Cargo.toml` Pattern (`crates/broomie-gui/Cargo.toml`)

Broomie gates all Rune dependencies behind an optional `rune-ui` feature (enabled by default). This allows building and testing GUI state/adapters in `--no-default-features` headless mode without compiling `wgpu`/`winit`:

```toml
[features]
default = ["rune-ui"]
rune-ui = ["dep:rune", "dep:rune-kit", "dep:zeroize", "dep:image"]

[dependencies]
# Disable default-features in workspace root; opt into exact features here:
rune = { workspace = true, features = [
  "accessibility",
  "embedded-fonts",
  "png",
  "svg",
  "native-file-dialog",
], optional = true }
# Note: Broomie uses `default-features = false` on `rune-kit`.
# For Clustivo, enable `features = ["syntax"]` (80-lang highlighting for YAML/JSON/logs)
# and optionally `"markdown"` / `"serde"` (for persisting `DockLayout`).
rune-kit = { workspace = true, features = ["syntax"], optional = true }

# Linux-only windowing, tray, file portal, and Wayland CSD
[target.'cfg(target_os = "linux")'.dependencies]
rune = { workspace = true, features = [
  "x11",
  "dbus",
  "wayland-csd-title",
], optional = true }

# macOS-only native Metal backend (faster & lower overhead than wgpu Metal)
[target.'cfg(target_os = "macos")'.dependencies]
rune = { workspace = true, features = ["metal-backend"], optional = true }

# Windows-only icon resource embedding
[target.'cfg(windows)'.build-dependencies]
winresource = { workspace = true }
```

### 2.3 Notable `rune` & `rune-kit` Optional Features

| Crate | Feature | What it enables |
| :--- | :--- | :--- |
| `rune` | `accessibility` | OS accessibility adapters via AccessKit (UIA on Windows, NSAccessibility on macOS, AT-SPI on Linux). |
| `rune` | `embedded-fonts` | Bundles Inter (Regular/Medium/SemiBold) as fallback (~1.25 MB). |
| `rune` | `png`, `svg` | Raster PNG/ICNS (`image`/`png`) and vector SVG (`resvg`) rendering. |
| `rune` | `native-file-dialog` | Native Open/Save/Folder pickers (`rfd`/AppKit/Win32 `IFileDialog`/XDG FileChooser portal via `dbus`). |
| `rune` | `x11` (Linux) | X11 windows, XWayland overlays, X11 shortcuts, `arboard` clipboard. Off = Wayland-only (`wl-clipboard-rs`). |
| `rune` | `dbus` (Linux) | System dark/light preference, `Tray`, Wayland GlobalShortcuts, Secret Service, FileChooser portal (`zbus`). |
| `rune` | `wayland-csd-title` (Linux) | Adwaita client-side window decorations with title on GNOME/Wayland (implies `wayland-csd-frame`). |
| `rune` | `metal-backend` (macOS) | Rune's native Metal renderer (`RUNE_GPU_BACKEND=wgpu` overrides at runtime). |
| `rune` | `tooling` | Enables `--snap`, `--tree`, `--scene`, `--html`, `--script`, `--trace` in **release** builds (always enabled in **debug** builds). |
| `rune` | `hot` | Enables Dioxus `subsecond` live function-body hot patching (`rune dev`). |
| `rune-kit` | `syntax` | 80-language build-time syntax highlighting via `rune-highlights` (YAML, JSON, Shell, Dockerfile, Go, Rust, etc. — **ideal for Clustivo**). |
| `rune-kit` | `markdown` / `mermaid` | CommonMark + GFM tables (`Markdown`) and 17 native diagram types (`mermaid`). |
| `rune-kit` | `serde` | `Serialize`/`Deserialize` on headless shell layout models such as `DockLayout`. |

### 2.4 `rune.toml` & `rune` CLI

`rune.toml` at the workspace root configures `rune dev` (watch-and-restart or live hot-patching):

```toml
# Rune CLI (`rune dev`) live watch-and-restart / hot-patch configuration.
[dev]
bin = "clustivo-gui"
patch = [
  "crates/clustivo-gui/src/views/**/*.rs",
  "crates/clustivo-gui/src/components/**/*.rs",
  "crates/clustivo-gui/src/theme.rs",
]
```

Optional CLI install (not required for standard `cargo run`, useful for hot-reload dev loop & pin checks):
```bash
cargo install --git https://github.com/anomalyco/rune --rev 18266e2165cdf532dfdec35de9068624e33abec4 rune-cli
# Commands: `rune dev`, `rune check`, `rune doctor`, `rune new <name>`
```

---

## 3. Workspace Architecture & Crate Layering Pattern

Broomie enforces a strict acyclic **layered DAG** across 13 crates. Clustivo should adopt this exact separation so Kubernetes/cluster domain logic is 100% testable without GPU or UI dependencies.

### 3.1 Broomie's 13-Crate Layering Model

| Layer | Crates | Responsibility & Dependency Rules |
| :--- | :--- | :--- |
| **Layer 0** | `broomie-platform`, `broomie-storage` | Zero domain deps. OS detection, `StandardPaths`, OS Keychain, process traits, bundled SQLite (`rusqlite`, WAL + `ReaderPool` + monotonic `PRAGMA user_version` migrations). |
| **Layer 0.5** | `broomie-helper` | Optional minimal-privilege local IPC service (peer-authenticated Unix socket / Windows Named Pipe). |
| **Layer 1** | `broomie-cleaners`, `broomie-monitor`, `broomie-analyzer`, `broomie-recovery` | Domain engines. **Must never depend on each other or on `broomie-core`.** Only depend on Layer 0. |
| **Layer 2** | `broomie-core` | 100% UI-agnostic async orchestrator: `CoreCommand`, `CoreEvent`, `CoreBackend` trait, `RealCoreBackend`, `MockCoreBackend` (`test-support` feature), `BroomieConfig`, `SafetyGuard`, shared daemon IPC. **Zero** `rune`, `rune-kit`, `ratatui`, `clap`, or `i18n` dependencies. |
| **Layer 2.5** | `broomie-i18n` | Shared localization tables, CLDR plurals, locale formatters. Depends **only** on `broomie-platform` (for `Language`). Zero UI deps. |
| **Layer 3** | `broomie-gui`, `broomie-tui`, `broomie-cli`, `broomie-mcp` | Thin frontends communicating exclusively over `Arc<dyn CoreBackend>` using `Clone + Serialize + Deserialize` DTOs. `broomie-cli` never depends on `broomie-gui`. |

### 3.2 Recommended Domain-to-UI Contract (`CoreBackend`)

From `crates/broomie-core/src/events/mod.rs`:

```rust
#[async_trait]
pub trait CoreBackend: Send + Sync {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: tokio::sync::mpsc::Sender<CoreEvent>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), AppError>;

    fn profile(&self) -> PlatformProfile;
    fn config(&self) -> AppConfig;
    fn paths(&self) -> StandardPaths;
}
```

**Why this pattern works so well with Rune:**
1. Every UI crate accepts `Arc<dyn CoreBackend>`.
2. `MockCoreBackend` (gated behind `features = ["test-support"]` in core) enables deterministic headless GUI unit tests, visual layout audits, and CPU screenshot generation without touching a live cluster or host OS.
3. All long-running operations stream incremental `CoreEvent`s (progress, log lines, watch updates, errors) over `mpsc::Sender` and support cooperative cancellation via `CancellationToken`.

### 3.3 Separating UI-Agnostic State from Rune Widgets (`GuiHost` + `GuiWidgets`)

In `crates/broomie-gui/src/`:
- **`state/`** (`GuiState`, `GuiAction`, filters, selections, view enums): Compiles **even with `--no-default-features`** (`#[cfg(feature = "rune-ui")]` only guards the `widgets: GuiWidgets` field).
- **`widgets.rs`** (`GuiWidgets`): Holds persistent Rune stateful models (`PaneState`, `TableState`, `TextEdit`, `TreeModel<T>`, `ToastStack<u64>`, `Pixels` caches, split ratios). Sensitive `TextEdit` fields implement `Drop` with `zeroize::Zeroize`.
- **`GuiHost` trait**: Implemented by **both** `GuiState` (for headless `Runtime<GuiState>` tests) and `RuneAppState` (for live desktop execution):

```rust
pub trait GuiHost: Sized + 'static {
    fn gui(&self) -> &GuiState;
    fn gui_mut(&mut self) -> &mut GuiState;
    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction);
}
```

Every view and component function is generic over `<S: GuiHost>` and takes `dispatch: fn(&mut S, &mut Tx, GuiAction)`. This lets the exact same view code run in live GPU mode (`dispatch_live`) and headless test mode (`dispatch_headless`).

---

## 4. Rune Application Lifecycle & Async Bridging

### 4.1 Binary Boot Sequence (`crates/broomie-gui/src/main.rs` & `app/mod.rs`)

1. **Hide console window on Windows release builds**:
   ```rust
   #![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
   ```
2. **Check headless agent-preview mode BEFORE single-instance lock or I/O**:
   ```rust
   if rune::is_headless() {
       clustivo_gui::run_gui_headless_preview();
   }
   ```
3. **Single-instance enforcement**:
   ```rust
   if !rune::single_instance("dev.clustivo.app") {
       return; // Another instance is already running; Rune focuses it
   }
   ```
4. **Create ONE multi-threaded Tokio runtime** and keep `_rt` alive across `app.run()`:
   ```rust
   let rt = tokio::runtime::Builder::new_multi_thread()
       .enable_all()
       .build()
       .expect("tokio runtime");
   let handle = rt.handle().clone();
   let _rt = rt; // Kept alive for the lifetime of the GUI
   clustivo_gui::run_gui_with_handle(backend, handle);
   ```
5. **Configure `AppSpec` and `App` builder**:
   ```rust
   let _ = rune::set_app_icon(EMBEDDED_APP_PNG.to_vec());

   let mut spec = AppSpec::new(
       "Clustivo",
       (1280.0, 820.0),
       || unreachable!("overridden by App::init"),
       view_app_state,
   );
   spec.min_size = Some((960.0, 620.0));
   spec.poll = Some(poll_app_state);
   spec.scenes = &[
       ("default", |s| preview::apply_scene_preset(&mut s.gui, "default")),
       // ... named preview scenes for `--scene <name> --snap <png> --tree <json>`
   ];

   let app = App::new(spec)
       .app_id("dev.clustivo.app")
       .titlebar(Titlebar::new(38.0))
       .tab_visits_controls(true)
       .color_scheme(initial_theme.color_scheme())
       .ambient_fps(30.0)
       .unfocused_fps(10.0)
       .keep_running() // Needed if minimizing to tray
       .on_key_capture(handle_global_key_capture)
       .on_popup_menu(|s: &mut RuneAppState, req: PopupMenuRequest, _tx| {
           s.popup_menu = Some(req);
       })
       .on_field_menu(|s: &mut RuneAppState, req: FieldMenuRequest, _tx| {
           s.field_menu = Some(req);
       })
       .on_visibility(|s, visible, tx| { /* pause/resume timers */ })
       .on_reopen(|s, has_visible_windows, tx| { /* macOS Dock click */ })
       .on_close_request(|s, tx| { /* hide to tray or tx.quit() */ CloseResponse::Close })
       .on_quit(|s, tx| { /* cancel tasks */ })
       .on_quit_cleanup(Duration::from_millis(800), |s, cleanup, _tx| {
           // Async graceful teardown before process exit
       });

   let handle = app.handle(); // Cloneable, Send + Sync `AppHandle<RuneAppState>`
   let app = app
       .init(move || RuneAppState::new(initial_gui, backend, rt_handle, handle.clone()))
       .on_ready(move |_| {
           ready_handle.update(|state, tx| {
               // Hydrate initial cluster views, start watchers, warm tray/overlays
               tx.instant();
           });
       });

   app.run();
   std::process::exit(0);
   ```

### 4.2 Background Async Tasks -> UI State Updates (`GuiTaskManager`)

Rune owns the main/UI thread. Background Tokio tasks **never** touch UI state directly; they push mutations back through **`AppHandle<S>`**:
- `handle.update(|state: &mut S, tx: &mut Tx| { ... })` — runs on the UI thread and schedules a repaint.
- `handle.update_if(|state: &mut S, tx: &mut Tx| -> bool { ... })` — runs on the UI thread and **only repaints if the closure returns `true`** (critical for keeping background watch/metric polling under `<1%` CPU using state fingerprints!).
- `handle.wake()` — wakes the event loop without mutating state (used by async icon/image decoders whose results are drained in `spec.poll`).

**Broomie's Multi-Slot Task Coordinator Pattern (`crates/broomie-gui/src/app/tasks.rs`):**
- Tasks are indexed by `TaskSlot` enum (e.g., for Clustivo: `ClusterConnect`, `ResourceWatch`, `PodLogs`, `ExecSession`, `HelmList`, `ManifestApply`, `MetricsPoll`).
- Each slot tracks `(gen_id: u64, cancel: CancellationToken)` plus deduplication keys (`SpawnPolicy::IgnoreIfRunning` for reads/scans vs `SpawnPolicy::AlwaysRun` for mutations).
- Generation checks (`s.tasks.is_current(slot, gen_id)`) prevent stale events from an older/cancelled task from clobbering newer state.
- **60 ms progress/stream batching** (`PROGRESS_BATCH_INTERVAL = Duration::from_millis(60)`): High-frequency `mpsc::Receiver<CoreEvent>` streams (e.g., Kubernetes pod logs, watch streams, large scans) are drained and coalesced into 60 ms batches before calling `handle.update_if(...)` so the UI never thrashes at 1000+ commits/sec.

### 4.3 Timers & Polling (`spec.poll` + `WakeKey`)

Avoid busy loops or `tokio::time::interval` for UI timers. Use Rune's keyed wake scheduler in `Tx`:
```rust
const WAKE_METRICS_POLL: WakeKey = WakeKey::new(1);
const WAKE_TOAST_PRUNE: WakeKey = WakeKey::new(2);

// Inside poll_app_state(s: &mut RuneAppState, _elapsed_secs: f64, tx: &mut Tx) -> bool:
tx.wake_after_key(WAKE_METRICS_POLL, Duration::from_secs(2));
// Cancel when window is hidden or tab is inactive:
tx.cancel_wake(WAKE_METRICS_POLL);
```

### 4.4 Secondary Floating Windows (`OverlayHandle<T>`)

Rune supports independent OS overlay windows (`OverlaySpec`, `OverlayOptions`, `OverlayHandle<T>`, `prewarm: true`) with their own state struct, bridged back to the main `RuneAppState` via `AppHandle<RuneAppState>::update(...)`. See `crates/broomie-gui/src/app/tray_overlay.rs`.

---

## 5. Design System, Theming, Typography & Icons

### 5.1 Theme Architecture (`crates/broomie-gui/src/theme.rs`)

Broomie wraps `rune_kit::Kit` in an app theme struct (`BroomieTheme`) cached in a `thread_local!` cache keyed by `(ThemeKind, system_dark, scale_key)`:

1. **Derive base tokens in OKLab via `Kit::from_palette_focus`**:
   ```rust
   let mut kit = Kit::from_palette_focus(
       PaletteSeed { bg: rgb(18, 22, 30), fg: rgb(233, 237, 243), accent: rgb(56, 189, 248) },
       PaletteFocus::Accent, // or PaletteFocus::Ink for HighContrast
   );
   ```
   *(Helper `rgb(r, g, b)` converts sRGB `u8` to linear `rune::Color` via `rune::theme::srgb_decode`.)*
2. **Override 5-level surface hierarchy** (fixes `Kit`'s default `bg_deep == bg_base` and gives crisp Light Mode elevation):
   - `bg_deep` (recessed sidebar/inspector) -> `bg_base` (workspace canvas) -> `layer_01` (elevated card) -> `layer_02` (active row / inset control) -> `layer_03` / `layer_04` (hover / strong inset).
   - Light Mode: `#ECEFF4` sidebar -> `#F4F6F9` canvas -> `#FFFFFF` cards with 2-layer drop shadows -> `#F1F4F8` inset controls.
   - Dark Mode (Adaptive): `#0D1016` -> `#12161E` -> `#181D27` -> `#1F2633`.
   - Supports 8 presets: `Adaptive`, `StudioLight`, `Catppuccin`, `TokyoNight`, `Gruvbox`, `Dracula`, `Nord`, and WCAG AAA `HighContrast` (disables glass blur, gradients, and glows).
3. **Tune semantic `StateColors` (`success`, `warning`, `danger`, `info`)** and modal `scrim` / `elevation.overlay`.
4. **Typography & Tabular Numerals**:
   - Enforce `features: "'tnum' 1"` on numeric `TextStyle`s (`ty_display`, `ty_hero`, `ty_kpi`, `ty_mono_num` with `"'tnum' 1, 'zero' 1"`) so live CPU/RAM/pod counts never jitter horizontally.
   - Support dynamic `ui_font_scale` (`0.9..=1.3`) via `scale_text_style` on both `kit.ty.*` and custom `TextStyle`s.

### 5.2 Icons

- **Built-in glyphs**: `rune_kit::glyphs` (`SEARCH`, `CLOSE`, `COPY`, `FOLDER`, etc.) and `rune_kit::shell::{SIDEBAR, INSPECTOR}`.
- **Custom monochrome SVG icons**: Define static `rune::Icon` structs rendered with `icon(&MY_ICON, 16.0).color(k.c.icon_muted)`:
  ```rust
  static ICON_CLUSTER: Icon = Icon {
      name: "clustivo-cluster",
      view: 16.0,
      body: r#"<circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
  };
  ```
- **Full-color SVG brand icons**: Embed via `include_str!(".../logo.svg")` in a `rune::Icon`; Rune rasterizes via `resvg` at device pixel density.
- **Dynamic RGBA textures**: Decode on background threads with `image`, store as `rune::Pixels::from_rgba(w, h, rgba)` in a bounded LRU cache.

---

## 6. Layout, Widgets & Clustivo-Relevant UI Patterns

### 6.1 Core Layout Primitives (`rune`)

- Flex containers: `col()`, `row()`, `el()`, `spacer()`, `text(...)`, `icon(...)`.
- Sizing & spacing: `.w_full()`, `.h_full()`, `.size(w, h)`, `.min_w(0.0)`, `.min_h(0.0)`, `.max_w(...)`, `.grow(1.0)`, `.shrink()`, `.padding(12.0)`, `.px(...)`, `.py(...)`, `.gap(8.0)`, `.center_y()`, `.flex_wrap()`.
- Visual styling: `.fill(color)`, `.border(1.0, color)`, `.radius(k.radius.md)`, `.continuous_corners()`, `.backdrop_blur(16.0)`, `.radial_gradient(...)`, `.box_shadow(...)`, `.clip_fade(...)`.
- Scrolling: `.scroll(ScrollSpec { stick_bottom: false })` (set `stick_bottom: true` for **live Kubernetes pod log tailing!**) chained with `.scroll_bar(k)` or `.scroll_bars_xy(k)`.
- Accessibility: `.key("unique-id")`, `.role("button" | "dialog" | "status" | "region" | "img")`, `.label(...)`, `.a11y_hidden()`.

### 6.2 Narrow-Pane & Cross-OS Wrapping Rules (Critical!)

From `AGENTS.md`: macOS SF Pro / Windows Segoe UI have wider metrics than Linux Inter. Always apply:
- Wrapping text in bounded widths: `.wrap().w_full().min_w(0.0)`
- Truncating single-line text: `.truncate().shrink().min_w(0.0)`
- Wrapping pill/action/filter bars: `.flex_wrap().shrink().min_w(0.0)`
- Always put `.min_w(0.0)` and `.min_h(0.0)` on growing flex containers (`col().grow(1.0).min_w(0.0).min_h(0.0)`) so scroll areas and tables shrink properly.

### 6.3 App Shell (`rune_kit::shell`)

Broomie uses a unified **3-pane desktop shell** (`SplitView`) with **no redundant internal `SplitPane`s**:
- **Left**: Resizable `Sidebar` backed by `PaneState::new(228.0).range(188.0, 300.0)` with `SidebarToggle::new().past_lights(14.0).in_header()`, `SidebarPeek`, and `PaneMotion::new().spring(Spring::new(0.28, 0.0))`.
- **Top**: Single unified `Toolbar` passed to `SplitView::toolbar(toolbar).toolbar_in_panel()` with `.titlebar_inset(cx.titlebar_inset())`.
- **Center**: Scrollable main content + optional pinned bottom docks/progress bars.
- **Right**: Contextual collapsible Inspector backed by `PaneState::new(330.0).range(260.0, 460.0).collapsed()`.
- **Additional shell widgets available in `rune_kit::shell` for Clustivo**:
  - `SplitPane` (draggable horizontal/vertical split — e.g., resource table on top, pod logs / terminal / YAML bottom drawer!)
  - `Dock` / `DockLayout` (multi-pane dockable IDE-style layout with drag drop targets, serializable via `rune-kit/serde`)
  - `TabStrip` (browser/IDE tab bar with drag-reorder, `TabGroup`s, and tear-out — ideal for multi-cluster / multi-log tabs!)

### 6.4 Virtualized Tables & Tree-Tables (`rune_kit::Table`)

Handles 100k+ rows smoothly with sticky resizable/reorderable headers, sorting, horizontal scroll, frozen columns, and collapsible tree rows (`TableRowNesting`):

```rust
let table = Table::new(
    |s: &S| &s.gui().widgets.pods_table,
    |s: &mut S| &mut s.gui_mut().widgets.pods_table,
    |s: &S| s.gui().filtered_pods_len(),
    |s: &S, i| Cow::Owned(s.gui().pod_uid_at(i)),
)
.column(TableColumn::new("name", "Name").flex(2.2).min(140.0).sortable())
.column(TableColumn::new("status", "Status").width(96.0).min(80.0).sortable())
.column(TableColumn::new("restarts", "Restarts").width(74.0).align(Align::End).sortable())
// Optional tree hierarchy (e.g. Namespace -> Deployment -> ReplicaSet -> Pod):
// .tree_column("name").tree_indent(14.0).row_nesting(|s, i| TableRowNesting::branch(depth, open))
.style(TableStyle { row_height: 36.0, ..TableStyle::from_kit(k) })
.scroll_wide(true)
.scroll_bar(true)
.cell(move |s: &S, i, col_id| { /* return Cell::text(...).mono() or Cell::el(...) */ })
.on_sort(move |s, col_id, dir, tx| { dispatch(s, tx, GuiAction::SortPods(col_id, dir)); })
.on_select(move |s, row_id, tx| { dispatch(s, tx, GuiAction::SelectPod(row_id)); })
.build(host, k);
```

### 6.5 Virtualized Trees (`rune_kit::Tree` & `TreeModel<T>`)

50k+ nodes at ~0.4 ms p50 (used in Broomie's Disk Tree & Recovery Tree; great in Clustivo for Cluster -> Namespace -> Resource Group trees or Helm chart file trees):

```rust
let tree_el = Tree::new(
    |s: &S| &s.gui().widgets.cluster_tree,
    |s: &mut S| &mut s.gui_mut().widgets.cluster_tree,
    |node| &node.label,
)
.row(|node, _row| TreeItem::new(&node.label).badge(&node.count_label))
.scroll_bar(true)
.build(host, k);
```

### 6.6 Tabs, Modals, Command Palette, Menus & Toasts

- **Overlay mounting**: Always collect overlays into `let mut layer = Vec::new();` and mount via `rune_kit::root(body, layer)` at the root element so popovers, dialogs, command palettes, menus, and toasts escape clipping ancestors.
- **Tabs**: `SegmentedControl::new(&labels, active_idx).as_tabs().on_pick(...)` for sub-views; `TabStrip` for closeable/reorderable tabs.
- **Modals / Dialogs**: `Dialog` (modal/non-modal, pinned footer) or custom overlay card with `.modal(true, on_dismiss).modal_click_outside(true)` over a `k.c.scrim` backdrop.
- **Command Palette (`Cmd/Ctrl+K` or `Cmd/Ctrl+P`)**: Floating overlay combining `TextInput` (`on_change`, `on_submit`) + scrollable filtered action list + `Keybind::new(&["Esc"])` keycaps.
- **Context Menus & Linux Menu Fallbacks**: `Menu`, `MenuItem`, `context_menu`; on Linux, handle `App::on_popup_menu` (`Menu::from_popup_menu`) and `App::on_field_menu` in the overlay layer.
- **Toast Notifications**: `rune_kit::ToastStack<u64>` (Sonner-style collapsible stack of up to 3 visible cards, hover-to-expand, pause auto-dismiss on hover).

### 6.7 Charts, Code/YAML, Diffs & Streaming Logs (High Value for Clustivo)

- **Sparklines & Metrics**: `rune_kit::LineChart` (multi-series, `.hovered(...)` + `.on_hover(...)` crosshair readout) and `rune_kit::BarChart`.
- **Custom GPU Canvas**: `rune::canvas_with(move |size, scale| Shape::new()...)` for radial gauges, node heatmaps, topology graphs, or resource utilization rings.
- **YAML / Manifest Viewer & Editor**: `rune_kit::CodeView` and `rune_kit::CodeEditor` (with `LineNumberGutter`, `IndentStyle`, and 80-language syntax highlighting via `rune-kit` feature `syntax` -> `rune-highlights`).
- **Live Manifest / Helm Revision Diffs**: `rune_kit::diff::DiffView` (`FileDiff::from_texts`, unified & split modes, word-level highlights, syntax coloring, virtualized scrolling).
- **Pod Logs & Diagnostics**: Virtualized list/table or `ScrollSpec { stick_bottom: true }` container with `rune_kit::FindBar` for search-in-logs, severity filter pills, and bounded ring buffer in state. *(Note: Rune does not include a built-in PTY/VT100 terminal emulator widget; for `kubectl exec` interactive terminals in Clustivo, pair a Rust VT parser like `vt100`/`alacritty_terminal` with a custom `rune::canvas_with` or monospaced row grid + `on_key_capture`.)*

---

## 7. Keyboard Shortcuts, i18n & Config Persistence

### 7.1 Keyboard Shortcuts (`App::on_key_capture`)

Global shortcuts are intercepted in `handle_key_capture(host, ev: &KeyEvent, tx: &mut Tx) -> bool` using `rune::Chord`:
- `"mod+..."` automatically maps to `Cmd` on macOS and `Ctrl` on Linux/Windows.
- Always guard bare single-key shortcuts (`j`, `k`, `Space`, `/`, `?`) with `if tx.text_focused() { return false; }`!

```rust
if Chord::parse("mod+k").is_ok_and(|c| c.matches_tx(ev, tx)) {
    dispatch(host, tx, GuiAction::ToggleCommandPalette);
    return true;
}
if rune_kit::shell::is_sidebar_toggle(ev) {
    host.gui_mut().widgets.sidebar_pane.toggle();
    return true;
}
if Chord::parse("mod+f").is_ok_and(|c| c.matches_tx(ev, tx)) {
    tx.focus("header-search-input", true);
    return true;
}
if tx.text_focused() {
    return false;
}
```

### 7.2 Internationalization (`broomie-i18n` Pattern)

- Separate Layer 2.5 crate with **zero UI dependencies** (only depends on platform `Language` enum + `chrono`).
- Static compile-time lookup tables with automatic fallback to English (`en`) and localized unknown sentinels.
- Ergonomic helpers: `tr(lang, key)`, `tr_fmt(lang, key, &[("name", val)])`, `tr_args(lang, key, &[...])`, `tr_plural(lang, key, count)`, plus locale-aware `format_number`, `format_bytes`, `format_date`, `format_time`.
- Automated unit tests assert 100% key parity across all supported languages.

### 7.3 Config & Secret Persistence

- **Paths (`StandardPaths` in Layer 0)**:
  - Uses `directories::BaseDirs` / `ProjectDirs` on macOS & Windows; respects `XDG_CONFIG_HOME` / `XDG_DATA_HOME` / `XDG_CACHE_HOME` / `XDG_STATE_HOME` on Linux.
  - Supports an absolute `CLUSTIVO_HOME` (mirroring `BROOMIE_HOME`) env override + `StandardPaths::for_home(tmp)` constructor for completely hermetic tests and GUI smoke runs!
- **Atomic TOML saves**: Serialize `AppConfig` via `toml`, write to a sibling temp file, then atomically rename to `config.toml` so crashes never corrupt user settings.
- **Secrets**: Never persist API tokens/credentials in plaintext TOML; use an OS `KeychainBackend` trait (`security -i` on macOS, `secret-tool` on Linux, Win32 `CredWriteW`/`CredReadW` on Windows, plus `MockKeychainBackend` for tests).

---

## 8. Cross-Platform Specifics (Linux, macOS, Windows)

### 8.1 Platform Compilation & Hygiene Rules (from `AGENTS.md`)

- Keep `#[cfg(target_os = ...)]` / `#[cfg(windows)]` / `#[cfg(unix)]` blocks minimal (FFI, OS syscalls, probes only); keep all parsing/normalization unconditional so Linux CI tests Windows & macOS logic too.
- Never interpolate `Path::display()` directly into raw JSON/TOML/YAML test strings (Windows `\` breaks escaping); use `serde_json::json!` or `serde_json::to_string`.
- Never use bare `std::thread::sleep` for async synchronization in tests; use `oneshot`/`Notify` or bounded polling loops.

### 8.2 Linux (Wayland & X11)

- **GPU backend**: `wgpu` Vulkan (auto-enabled by `rune` on Linux).
- **Required system build packages** (Debian/Ubuntu):
  ```bash
  sudo apt-get install -y --no-install-recommends \
    libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libxcb-render0-dev \
    libxcb-shape0-dev libxcb-xfixes0-dev libfontconfig1-dev libxkbcommon-x11-0 pkg-config
  ```
- **Headless CI / Xvfb GUI smoke packages**: add `xvfb xauth dbus-x11 libvulkan1 mesa-vulkan-drivers libgl1-mesa-dri`.
- **In-window menus**: Wire `App::on_popup_menu` + `App::on_field_menu` and render them via `Menu::from_popup_menu(...)` into the `rune_kit::root` overlay layer.
- **Nix**: Wrap the GUI binary with `makeWrapper` setting `LD_LIBRARY_PATH` to include `fontconfig`, `libxkbcommon`, `wayland`, `libX11`, `libxcb`, `vulkan-loader`, `libGL`.

### 8.3 macOS (Apple Silicon & Intel)

- **GPU backend**: Enable `rune` feature `metal-backend` under `[target.'cfg(target_os = "macos")'.dependencies]`.
- **Titlebar & Traffic Lights**: Use `App::titlebar(Titlebar::new(38.0))`, pass `cx.titlebar_inset()` into `SplitView::titlebar_inset(...)`, and offset sidebar toggle with `.past_lights(14.0)`.
- **Dock reopen**: Wire `App::on_reopen` to reopen/focus the main window when the user clicks the Dock icon after closing all windows.
- **Signing & `.dmg`**: Ad-hoc `codesign` is the minimum floor on Apple Silicon (unsigned Mach-O binaries will not execute); production releases use Developer ID + notarization.
- **Cross-typechecking from Linux**: Broomie checks `aarch64-apple-darwin` directly on Linux using `rustup target add aarch64-apple-darwin` + `zig cc -target aarch64-macos` (`scripts/audit/macos_check.sh`) so `#[cfg(target_os = "macos")]` arms never break before hitting macOS CI.

### 8.4 Windows (`x86_64-pc-windows-msvc` & `aarch64-pc-windows-msvc`)

- **GPU backend**: `wgpu` D3D12 (automatically falls back to WARP software rasterizer when no hardware GPU exists).
- **8 MiB Stack**: Set `rustflags = ["-C", "link-arg=/STACK:8388608"]` in `.cargo/config.toml`.
- **No console window**: `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` in `main.rs`.
- **Embedded `.ico`**: `build.rs` uses `winresource::WindowsResource::new().set_icon(...)`.
- **Faster CI linking**: Use `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=lld-link.exe` (via LLVM or rustc's bundled `rust-lld.exe`).
- **Cross-typechecking from Linux**: Check `x86_64-pc-windows-gnu` with `gcc-mingw-w64-x86-64` (natively or inside a `rust:1.100.1-bookworm` Docker container, see `scripts/audit/windows_check.sh`). Note: on Windows GNU targets, `dlltool` from MSYS2/MinGW-w64 is required for `raw-dylib` imports (`rust-lang/rust#140704`).

---

## 9. Headless Testing, Visual Audits & Quality Gates

Rune's biggest superpower for agentic and CI-driven development is **first-class headless execution and inspection**.

### 9.1 Headless `Runtime` Layout Audits (Zero GPU, Zero Display)

From `crates/broomie-gui/tests/visual_layout_audit.rs` and `src/preview.rs`:

```rust
let mut rt = rune::Runtime::new(state, view_gui, (1280.0, 820.0), rune::Env::new(true, 1.0));
rt.frame(0.0);
rt.frame(0.05);

let elements: Vec<rune::ElementInfo> = rt.elements();
```

`rt.elements()` returns every laid-out element's `key`, `path`, `role`, `label`, `text`, `rect: [x, y, w, h]`, `parent`, `clips`, `scroll_axes`, `opacity`, and `raised` flag. Broomie asserts on every scene (across `960×620`, `1280×820`, `1728×1117@2x`, `1920×1080@2x`, Dark/Light, multiple locales, and `ui_font_scale = 1.15`):
- `toolbar_count == 1` and `empty_toolbars == 0`
- Zero horizontal overflows beyond viewport / clipping bounds
- Zero sibling text overlaps & zero traffic-light overlaps
- Zero raw debug/template text leaks
- Non-empty widget tree (`total_elements >= 50`)

> **Tip**: Run deep layout audit tests on an 8 MiB stack thread (`std::thread::Builder::new().stack_size(8 * 1024 * 1024)`) and shard combinatorial test matrices into separate `#[test]` functions so each test stays well under 30 s.

### 9.2 Pure-CPU PNG Screenshot Rendering (`CpuPainter`)

Zero GPU, zero Vulkan driver, zero display server required (from `crates/broomie-gui/src/preview.rs`):

```rust
rt.frame(0.0);
rt.settle_all();
rt.frame(0.0);

let mut painter = rune::render::cpu_boot::CpuPainter::new(4); // 4 worker threads
let pixels = painter.capture_subtree(&mut rt, "clustivo-root")?;
pixels.with_rgba(|w, h, rgba| {
    image::save_buffer_with_format(out_path, rgba, w, h, image::ColorType::Rgba8, image::ImageFormat::Png)
});
```

### 9.3 Built-in Binary Headless CLI Flags (`gui_smoke.sh`)

Every Rune binary in debug mode (or release mode with `rune/tooling`) automatically supports:
```bash
# List registered AppSpec::scenes
./target/debug/clustivo-gui --list-scenes

# Export accessibility/element tree JSON + GPU-rendered PNG (uses Vulkan / Lavapipe on Linux)
./target/debug/clustivo-gui --scene default --tree /tmp/tree.json --snap /tmp/snap.png

# Live window smoke under Xvfb
xvfb-run -a timeout 4s ./target/debug/clustivo-gui --standalone
```
If no hardware GPU is present on Linux, point `VK_DRIVER_FILES` and `VK_ICD_FILENAMES` to a Mesa Lavapipe software Vulkan ICD JSON (`libvulkan_lvp.so`).

### 9.4 Broomie's Single-Source-of-Truth Verification Gate (`mise run verify`)

All checks live in `scripts/audit/*.sh` and are called identically by local developers, `lefthook`, and GitHub Actions CI:
1. **Format**: `cargo fmt --all -- --check` + `taplo format --check` on all tracked `*.toml`
2. **Typos**: `typos`
3. **Lockfiles**: `cargo metadata --locked` check
4. **Lint**: `cargo clippy --locked --workspace --all-targets -- -D warnings` + headless GUI `--no-default-features`
5. **Build**: `cargo build --workspace --locked` + headless GUI `--no-default-features`
6. **Test**: `cargo nextest run --workspace --locked --profile ci --no-input-handler` + headless GUI `--no-default-features`
7. **Audit**: `cargo deny check`, `cargo audit`, `cargo machete`
8. **GUI Smoke**: `scripts/audit/gui_smoke.sh` (scene list + tree/PNG export + 4s Xvfb live boot)
9. **Cross-Target Typechecks**: `macos_check.sh` (`aarch64-apple-darwin` via Zig) & `windows_check.sh` (`x86_64-pc-windows-gnu` via MinGW or Docker)
10. **Exit code 77 convention**: Missing local host tool prints `SKIP:` and exits `77` (never `0`), so CI fails loudly if a gate didn't execute.

---

## 10. Packaging, Distribution & CI/CD

### 10.1 Release Matrix (`dist-workspace.toml` + `.github/workflows/release.yml`)

Broomie uses **`cargo-dist` 0.34.0** for 6 targets:
- `aarch64-apple-darwin`, `x86_64-apple-darwin` -> `.tar.xz` + `.dmg` (`Broomie.app`) + Homebrew Cask/Formula
- `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` -> `.tar.xz`, `.AppImage`, `.deb`, `.rpm`, Flatpak (`flathub`), Snap (`snapcraft.yaml`, `core24`), AUR (`PKGBUILD`), Nix (`flake.nix`)
- `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` -> `.zip`, WiX `.msi` (`crates/<gui>/wix/main.wxs` + `[package.metadata.wix]`), Scoop, Winget
- **Desktop assets** (`assets/`): SVG + 128/256/512 PNG + `.icns` + `.ico`, `.desktop` file, AppStream `*.metainfo.xml`.
- **CI Matrix (`ci.yml`)**: `preflight` -> native `[ubuntu-latest, macos-15, windows-latest]` -> `gui-smoke` (Xvfb + Lavapipe) -> `packaging-smoke` (`.deb`/`.rpm`) -> `windows-typecheck` -> `macos-typecheck` -> `dist-plan` -> `CI Required` aggregator job.

---

## 11. Local Development Environment Audit

Verified via read-only commands on this host (`Linux omarchy 7.3.6-17-omarchy x86_64`, tty session without `DISPLAY`/`WAYLAND_DISPLAY`):

### 11.1 Rust & `mise` Toolchain

> **Important**: `rustc`, `cargo`, `rustup`, `helm`, `cargo-nextest`, `cargo-deny`, `zig`, etc. are managed by **`mise` 2026.12.8** (`/usr/bin/mise`). No global `rust` version is currently set in `~/.config/mise/config.toml`, so bare `cargo` fails in `/home/oo00spy00oo/Work/Sources/clustivo` until Clustivo has its own `mise.toml` (with `rust = "1.100.1"` + `mise trust`) or commands are run via `mise x rust@1.100.1 -- <cmd>`.

| Tool | Status | Exact Version / Location |
| :--- | :--- | :--- |
| `rustc` / `cargo` | Installed in `mise` | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| Installed Rust targets | Ready | `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-gnu` |
| `rune` CLI | **Not installed** | Optional; `anomalyco/rune` rev `18266e2` is already cached in `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/18266e2/` |
| `cargo-nextest` | Installed in `mise` | `0.9.154` (and `0.9.152`) |
| `cargo-deny` / `cargo-audit` / `cargo-machete` | Installed in `mise` | `0.22.3` / `0.23.0` / `0.10.1` |
| `cargo-dist` / `cargo-binstall` / `bacon` | Installed in `mise` | `0.34.0` / `1.30.0` / `3.27.0` |
| `taplo` / `typos-cli` / `just` / `lefthook` / `git-cliff` | Installed in `mise` | `0.10.0` / `1.53.0` / `1.59.0` / `2.3.3` / `2.14.2` |
| `zig` (macOS cross-check) | Installed in `mise` | `0.17.1` |
| `x86_64-w64-mingw32-gcc` | **Not installed** | Windows cross-check can run via Docker (daemon is running) |
| `nix` | **Not installed** | — |
| `pkg-config` / `clang` | Installed (`/usr/bin/`) | `pkg-config 3.0.11`, `clang` present |

### 11.2 Linux GUI & Headless Smoke Prerequisites

| Dependency | Status | Details |
| :--- | :--- | :--- |
| `xkbcommon` / `wayland-client` | **Installed** | `1.13.2` / `1.26.0` |
| `x11` / `xcb` / `xcb-render` / `xcb-shape` / `xcb-xfixes` | **Installed** | `1.8.14` / `1.17.0` |
| `fontconfig` / `vulkan` | **Installed** | `2.18.4` / `1.4.363` |
| `Xvfb` / `xvfb-run` | **Installed** | `/home/oo00spy00oo/.local/bin/{Xvfb,xvfb-run}` |
| Software Vulkan ICD (Lavapipe) | **Cached** | `/home/oo00spy00oo/.cache/broomie-ci-tools/lavapipe.json` (no system `/usr/share/vulkan/icd.d/`; export `VK_DRIVER_FILES` / `VK_ICD_FILENAMES` for headless GPU `--snap`) |

### 11.3 Kubernetes & Container Ecosystem Tools (for Clustivo Dev/Testing)

| Tool | Status | Version / Notes |
| :--- | :--- | :--- |
| `kubectl` | **Global default (`mise`)** | Client `v1.37.2` (Kustomize `v5.8.1`); `1.37.3` & `1.37.4` also in `mise` |
| `docker` | **Installed & RUNNING** | `29.10.1` (`docker info` succeeds) + `docker-compose 5.8.0` |
| `podman` | **Installed** | `/usr/bin/podman` |
| `helm` | Installed in `mise` | `v4.3.2` (add `helm = "4.3.2"` to `mise.toml` or `mise x helm@4.3.2 -- helm`) |
| `k3d` (with k3s) | Installed in `mise` | `k3d v5.9.0` (default `k3s v1.35.5-k3s1`) — **best option for real local K8s cluster testing via Docker** |
| `kwok` | Installed in `mise` | `0.8.0` (`github:kubernetes-sigs/kwok`) — ideal for simulating thousands of nodes/pods in Clustivo perf tests |
| `kind` / standalone `k3s` | **Not installed** | Use `k3d` (already installed + Docker running) or `kwok` |
| Other K8s tools in `mise` | Installed in `mise` | `flux2 2.10.1`, `helmfile 1.8.5`, `kubeconform 0.8.0`, `skaffold 2.25.0`, `k0sctl 0.33.1`, `yq 4.54.3`, `jq 1.8.2` |

### 11.4 Immediate First-Step Checklist for Clustivo Scaffolding

1. Create `rust-toolchain.toml` (`1.100.1`), `mise.toml` (pinning `rust = "1.100.1"`, `cargo:cargo-nextest = "0.9.154"`, `cargo:cargo-deny = "0.22.3"`, `taplo = "0.10.0"`, `zig = "0.17.1"`, `helm = "4.3.2"`, `k3d = "5.9.0"`), and run `mise trust` in `/home/oo00spy00oo/Work/Sources/clustivo`.
2. Add root `Cargo.toml` with `edition = "2024"`, `resolver = "3"`, `rune` + `rune-kit` pinned to `18266e2165cdf532dfdec35de9068624e33abec4`, and all 9 `[patch.crates-io]` entries.
3. Add `.cargo/config.toml` with the 8 MiB Windows MSVC stack flag (`/STACK:8388608`).
4. Scaffold layered crates (`clustivo-platform` -> `clustivo-kube` / `clustivo-core` -> `clustivo-i18n` -> `clustivo-gui` with optional `rune-ui` feature + `MockCoreBackend` under `test-support`).
5. Wire `Runtime::new` layout audits + `CpuPainter` PNG preview example from day one so every view can be verified headlessly with zero GPU.
