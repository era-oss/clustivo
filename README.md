<p align="center">
  <img src="assets/clustivo.svg" width="96" height="96" alt="Clustivo logo" />
</p>

<h1 align="center">Clustivo</h1>

<p align="center">
  Local-first, cross-platform native Kubernetes Desktop IDE built in <strong>Rust</strong> and the <strong>Rune</strong> GPU UI framework.
</p>

<p align="center">
  Zero mandatory login · Zero telemetry · Zero required in-cluster agents · Read-only kubeconfig posture
</p>

---

## Highlights

- **Simultaneous Multi-Cluster Explorer** — Discover and live-watch multiple kubeconfig files (`~/.kube/config`, `$KUBECONFIG`, OS-aware `;` / `:` splitting) without ever mutating them. Fault-isolated sessions, cluster folders/badges (`Dev`, `Staging`, `Prod`), Exec-plugin and TLS-warning indicators, and a pinned Hotbar rail.
- **k9s Velocity inside a Native Desktop IDE** — Switch views and resources immediately with `:` command mode (`:po`, `:dp`, `:svc`, `:helm`, `:topo`, `:popeye`, `:pf`, `:cap`, `:rbac`), global fuzzy command palette (`Cmd/Ctrl+K`), Vim/k9s shortcuts, and Error Zoom (`Ctrl+z`).
- **Virtualized 100k+ Row Tables & Property Filter DSL** — Filter across visible and hidden columns (`status = Running`, `node : worker-1`, `restarts > 0`, `/err|warn/`, `-l app=api`), with derived worst-pod health summaries (`CrashLoopBackOff (2) +1`) and hover breakdown cards.
- **Contextual Inspector Drawer & Safe YAML Diffs** — Collapsible resource cards with minimize-to-dock-tab support, live YAML editing (`managedFields` strip toggle), unified/split diff preview, `--dry-run=All` Server-Side Apply, cross-cluster drift diffs, and explicit Secret decode/reveal.
- **Multi-Pod Stern-Style Streaming Logs** — Deterministic color-coded log fan-in with ANSI SGR rendering, JSON detection, include/exclude regex and fuzzy search, previous container logs, and raw-line copy.
- **Embedded Terminal, Pod Exec & Node Debug Shell** — Damage-tracked `alacritty_terminal` GPU cell grid for direct WebSocket `exec`/`attach` and context-scoped local shells (`portable-pty`) with isolated temporary kubeconfigs.
- **Resilient Port-Forwarding (`:pf`)** — Track local forwards across clusters with `EndpointSlice` resolution and transparent Service auto-rebind when backing pods restart.
- **Zero-CLI Helm v3 Inspection** — Pure-Rust decoder for `sh.helm.release.v1.*` Secrets/ConfigMaps (double Base64 + bounded gzip) with instant revision diffs.
- **Agentless Intelligence & GPU Topology** — Pure-Rust Popeye-style cluster sanitizer (`0–100` score), deterministic pod triage cards, RBAC Subject Tree (`SSAR`/`SSRR`), unified CPU/memory capacity matrix, Control Plane Health Strip (`NotVisible`-aware), and interactive 4-layout GPU topology maps (`Architecture`, `Lanes`, `Grouped`, `Force`).
- **SafetyGuard & Themes** — Global `--read-only` flag, per-cluster Production Read-Only locks, typed resource-name confirmation gates, and 4 built-in themes (`Adaptive` Dark, `StudioLight`, `HighContrast` AAA, `K9sDense`).

## Architecture (Strict 9-Crate Acyclic DAG)

```text
Layer 3:   clustivo-gui       (Rune + rune-kit desktop app; sole binary enabling k8s-openapi/v1_34 & aws-lc-rs)
Layer 2.5: clustivo-i18n      (Zero-UI localization tables; depends only on clustivo-types)
Layer 2:   clustivo-core      (CoreBackend trait, RealCoreBackend, MockCoreBackend, SafetyGuard)
Layer 1:   clustivo-k8s       (kube 5.3 pool, aggregated discovery, reflectors, SSA, exec/logs/PF, fakekube)
           clustivo-helm      (Pure-Rust Helm v3 decoder, revision diffs, GitOps adapters)
           clustivo-analysis  (100% pure in-memory: sanitizer, pod triage, petgraph topology, RBAC, capacity)
           clustivo-terminal  (alacritty_terminal grid, portable-pty local shell, Stern LogEngine)
Layer 0.5: clustivo-platform  (StandardPaths + CLUSTIVO_HOME, KeychainBackend, SQLite WAL, TOML, OS process helpers)
Layer 0:   clustivo-types     (Pure DTOs, Quantity, ColumnFilterExpr, CoreCommand / CoreEvent)
```

Layer 1 crates never depend on each other or on `clustivo-core`, keeping compilation fast and business logic cleanly isolated from UI and I/O.

## Build & Run

Clustivo pins Rust `1.100.1` (Edition `2024`, Cargo `resolver = "3"`) via `rust-toolchain.toml` and `mise.toml`.

### Prerequisites

- **All platforms:** [mise](https://mise.jdx.dev/) (recommended) or Rust `1.100.1`, plus `cmake` and `perl` (for `aws-lc-rs`).
- **Linux:** `pkg-config`, `libxkbcommon-dev`, `libwayland-dev`, `libx11-dev`, `libxcb1-dev`, `libxcb-render0-dev`, `libxcb-shape0-dev`, `libxcb-xfixes0-dev`, `libfontconfig1-dev` (plus `xvfb` and `mesa-vulkan-drivers` for headless live-window smoke tests).
- **macOS:** Xcode Command Line Tools (uses native Metal via `rune/metal-backend`).
- **Windows:** Visual Studio Build Tools with C++ workload (uses D3D12 via `wgpu`; `.cargo/config.toml` sets an 8 MiB MSVC stack and spawns child CLIs with `CREATE_NO_WINDOW`).

### Quick Start

```bash
# Trust tool versions (first time only)
mise trust

# Build and run (auto-falls back to --demo when no kubeconfig is found)
mise exec -- cargo run -p clustivo-gui

# Launch directly in offline demo mode (MockCoreBackend)
mise exec -- cargo run -p clustivo-gui -- --demo

# Launch headless without GPU/display (compiles state & logic only)
mise exec -- cargo check -p clustivo-gui --no-default-features
```

## CLI Flags

| Flag | Description |
| :--- | :--- |
| `--demo` | Force offline demo mode powered by `MockCoreBackend` (3 seeded clusters). |
| `--kubeconfig <path>` | Load a specific kubeconfig file instead of default discovery. |
| `--context <name>` | Pre-select a cluster context on startup. |
| `--theme <preset>` | Override theme: `dark` / `adaptive`, `light` / `studio-light`, `high-contrast` / `aaa`, `k9s-dense` / `k9s`. |
| `--lang <code>` | Set UI locale (`en`, `vi`). |
| `--read-only` / `--readonly` | Enforce global Read-Only mode (blocks all mutating actions). |
| `--screenshot <scene> <out.png>` | Export a pure-CPU `CpuPainter` PNG of a preview scene (no GPU or display required). |

Available `--screenshot` scenes: `workloads-inspector`, `command-palette`, `pulse-dark`, `workloads-light`, `high-contrast`, `k9s-dense`, `narrow-960`.

```bash
mise exec -- cargo run -p clustivo-gui -- --screenshot workloads-inspector target/workloads.png
```

## Keyboard Shortcuts

`mod` is `Cmd` on macOS and `Ctrl` on Linux/Windows. Single-key bindings are automatically suppressed while typing in text inputs or terminal tabs.

| Shortcut | Action |
| :--- | :--- |
| `mod+k` / `mod+p` | Open global fuzzy Command Palette |
| `:` | Open k9s Command Mode (`:po`, `:dp`, `:svc`, `:no`, `:ns`, `:ctx`, `:helm`, `:topo`, `:pulse`, `:popeye`, `:cap`, `:pf`, `:rbac`) |
| `/` or `mod+f` | Focus Property Filter Bar / Find |
| `mod+b` | Toggle Sidebar ↔ 64 px Icon Rail |
| `mod+j` | Toggle Bottom Dock (Logs / Terminal / Minimized Inspector) |
| `mod+1`..`mod+9` | Switch Hotbar Cluster #1..#9 |
| `ctrl+z` | Toggle Error Zoom (hide healthy rows) |
| `j` / `k` or `↑` / `↓` | Move table/tree selection |
| `Enter` / `d` | Open Inspector Drawer |
| `y` / `e` | View YAML / Edit YAML (`DiffView` + dry-run SSA) |
| `l` / `p` | Stream Logs / Previous Container Logs |
| `s` | Pod Shell (`exec`) or Scale workload |
| `x` | Toggle Secret Base64 decode/reveal |
| `f` | Open Port-Forward dialog |
| `ctrl+d` / `ctrl+k` | Delete (confirmed) / Force Delete |
| `?` | Toggle live keyboard shortcut cheat sheet |
| `Esc` | Close active overlay, drawer, or command mode |

## Verification & Smoke Scripts

```bash
# Full local verification gate (fmt, taplo, typos, clippy, nextest, cargo-deny)
./scripts/verify.sh

# Pure-CPU CpuPainter PNG exports across all 7 preview scenes + optional Xvfb live launch
./scripts/gui_smoke.sh

# Ephemeral k3d live cluster smoke test (isolated temporary kubeconfig; never touches ~/.kube/config)
./scripts/k3d_smoke.sh
```

## Documentation

- [Master Feature Specification & Roadmap](docs/FEATURES.md)
- [Master Technical Architecture & Implementation Blueprint](docs/ARCHITECTURE.md)
- [Tech Stack & Rune GUI Reference](docs/tech-stack-reference.md)

## License

Licensed under the [GNU General Public License v3.0 (GPL-3.0-only)](LICENSE).
