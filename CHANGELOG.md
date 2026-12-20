# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0](https://github.com/era-oss/clustivo/releases/tag/v0.1.0) - 2026-12-20

Initial public release of **Clustivo**, a local-first, zero-telemetry native Kubernetes Desktop IDE built in Rust with Rune GPU rendering for Linux, macOS, and Windows (licensed under `GPL-3.0-only`).

### Added

- **Multi-Cluster & Local-First Connectivity (`clustivo-k8s`, `clustivo-platform`)**:
  - Read-only multi-file `KUBECONFIG` discovery with live file watching, cluster catalog folders/tags, pinned Hotbar, Application Projects, and local-dev cluster detection (`k3d`, `kind`, `minikube`, `OrbStack`, `Rancher Desktop`, `Docker Desktop`, `MicroK8s`, `Colima`).
  - Fault-isolated multi-cluster connection pool, client-side QPS/burst rate limiting, reusable HTTP/SOCKS5 proxy and SSH bastion/Coder tunnel profiles, guided AWS EKS / Azure AKS / GCP GKE import wizards, and interactive exec-plugin / SSO device-code re-authentication.
  - Per-cluster & global Read-Only locks (`SafetyGuard`) with automatic Production detection, typed resource-name confirmation gates, Secret redaction, and local SQLite WAL write-audit trail.
- **High-Throughput Resource Explorer, Editor & Diagnostics (`clustivo-gui`, `clustivo-analysis`, `clustivo-core`)**:
  - Virtualized multi-cluster & multi-namespace resource tables with column-aware Property Filter DSL, hidden-match chips, Error Zoom, custom promoted label columns, `:all` exhaustive cluster sweep, and ad-hoc RFC 9535 JSONPath queries with CSV/JSON export.
  - Contextual slide-out Inspector Drawer (minimizable to bottom dock) with live YAML editor, `managedFields` stripping, clean GitOps `Neat` YAML export, diff-on-save, 3-way 409 conflict merge, Server-Side Apply, dry-run diff, live `/openapi/v3` field documentation, 36 cluster-aware YAML templates, bidirectional Form ↔ YAML editing, and local Git/Kustomize/Helm drift diff.
  - First-class workload lifecycle actions (scale, rollout restart/rollback, pod delete, cordon/drain/uncordon, safe PVC resize, container file browser, in-place Secret reveal/edit, dynamic CRD browser with `additionalPrinterColumns`, Admission Webhooks & ValidatingAdmissionPolicy inspector, and 8 auto-activated Ecosystem Operator micro-views).
- **Streaming Logs, Native Terminal & Port-Forwarding (`clustivo-terminal`, `clustivo-k8s`)**:
  - Multi-pod / multi-container aggregated log streaming with deterministic colors, ANSI SGR, JSON inspector, include/exclude regex filtering, rollout follow, and bounded 64 MiB ring buffer.
  - Native VT100/xterm terminal grid (`alacritty_terminal`) supporting interactive Pod `exec`/`attach`, context-scoped local shells (`portable-pty`), and 1-click ephemeral Node Debug shells.
  - Unified Port-Forward Manager (`:pf`) with `EndpointSlice` Service resolution, auto-rebind on Pod replacement, IPv6-safe URLs, and built-in HTTP latency/RPS burst benchmarking.
- **Visual Topology, Observability, Security, FinOps & GitOps (`clustivo-analysis`, `clustivo-helm`)**:
  - Control Plane Health Strip (`/livez`, `/readyz`), Triage-First Cluster Pulse, Capacity Matrix, golden-signal & PSI diagnostics, multi-tenant Prometheus/Mimir explorer (`promql.toml`), Live Events burst histogram, and synchronized time-cursor correlation.
  - 4-layout GPU Resource Map with blast-radius highlighting and PNG/SVG/PDF export, 1/2-hop Ego Map, XRay tree, Node Topology, Pod/Node Heatmap, zero-agent NetworkPolicy/Cilium Reachability Matrix, Reconstructed Change Timeline, local SQLite Config Snapshot Time-Machine, and Hubble/Istio/Kubeshark traffic flow overlays.
  - Zero-CLI native Helm v3/v4 release secret decoder and revision diff, Helm CLI repo/install/upgrade/rollback with `values.schema.json` dynamic forms, and native Argo CD / Flux CD GitOps views.
  - Pure-Rust Cluster Sanitizer (`:popeye`), deterministic Pod triage cards, RBAC effective permissions explorer (`:rbac`), TLS Certificate Expiry Inspector, offline Kubernetes Upgrade Readiness scanner, Cloud IAM ↔ RBAC insights, local Trivy CLI + Trivy Operator Security Center, custom Policy Packs with SARIF 2.1.0 export, FinOps rightsizing + optional OpenCost/offline pricing sheet, declarative Action Plugins (`plugins.toml`), opt-in ACP/BYOK/Ollama "Ask First" AI panel, local read-only MCP server, and sandboxed WASM extension loader.
- **Native UX, Localization, Headless CLI & Cross-Platform Auto-Updater (`clustivo-gui`, `clustivo-i18n`, `clustivo-platform`)**:
  - 4 WCAG-verified themes (`AdaptiveDark`, `StudioLight`, `HighContrast` AAA, `K9sDense`), Developer & Operator personas, k9s command mode (`:`), fuzzy Command Palette (`Cmd/Ctrl+K`), AccessKit accessibility roles/labels, and complete English + Vietnamese (`EN`/`VI`) localization.
  - Headless CLI companion (`--snapshot`, `--sanitize`, `--diff`, `--screenshot`) and optional `--no-default-features` headless binary build.
  - Cross-platform Auto-Updater with 14-origin install-method detection, 12h ETag release discovery, fail-closed Ed25519 Minisign + SHA-256 verification, macOS `codesign` anti-downgrade protection, and pure-Rust 3-OS self-updating trampoline with 3-second crash rollback watchdog.

### Verification

- Completed 3 full feature-completeness audit rounds (`113/114` implemented features, `127/127` core commands wired), 5 adversarial code-review rounds (`125` defects resolved, `507` workspace unit/integration/layout tests + `45` headless tests), and full-stack live 2-node `k3d` (`v1.35.5+k3s1`, `helm v4.3.2`) E2E verification.
