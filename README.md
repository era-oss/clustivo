# Clustivo

**Clustivo** is a local-first, cross-platform (Linux, macOS, Windows) native Kubernetes Desktop IDE built in **Rust** and the **Rune** GPU UI framework.

- **Zero mandatory login, zero telemetry, zero required in-cluster agent**
- **Read-only kubeconfig posture** with multi-cluster live explorer, k9s-speed keyboard navigation (`:po`, `Cmd/Ctrl+K`, property filter DSL), virtualized 100k+ row tables, multi-pod Stern-style log streaming, embedded terminal & pod `exec`, resilient port-forwarding, native Helm v3 secret inspection & revision diffs, agentless Popeye-style cluster sanitizer, and 4-layout GPU topology maps.

## Architecture & Docs

- [Master Feature Specification & Roadmap](docs/FEATURES.md)
- [Master Technical Architecture & Implementation Blueprint](docs/ARCHITECTURE.md)
- [Tech Stack & Rune GUI Reference](docs/tech-stack-reference.md)

## Quick Start

```bash
mise trust
mise exec -- cargo check --workspace --all-targets
mise exec -- cargo test --workspace
mise exec -- cargo run -p clustivo-gui
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
