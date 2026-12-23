# Bundled Official Ecosystem Logos

These vector logos are bundled locally so Clustivo renders offline with zero runtime HTTP requests or telemetry.

| File | Project | Upstream Source | License / Usage Policy |
| --- | --- | --- | --- |
| `argocd.svg` | Argo CD (CNCF) | <https://raw.githubusercontent.com/cncf/artwork/main/projects/argo/icon/color/argo-icon-color.svg> | Linux Foundation Trademark Policy ([cncf/artwork LICENSE.md](https://github.com/cncf/artwork/blob/main/LICENSE.md)) |
| `fluxcd.svg` | Flux CD (CNCF) | <https://raw.githubusercontent.com/cncf/artwork/main/projects/flux/icon/color/flux-icon-color.svg> | Linux Foundation Trademark Policy ([cncf/artwork LICENSE.md](https://github.com/cncf/artwork/blob/main/LICENSE.md)) |
| `external-secrets.svg` | External Secrets Operator (CNCF) | <https://raw.githubusercontent.com/cncf/artwork/main/projects/external-secrets-operator/icon/color/eso-icon-color.svg> | Linux Foundation Trademark Policy ([cncf/artwork LICENSE.md](https://github.com/cncf/artwork/blob/main/LICENSE.md)) |
| `gateway-api.svg` | Kubernetes Gateway API (SIG-Network) | <https://kubernetes.io/blog/2026/08/03/gateway-api-v1-6-release/gateway-api-logo.svg> (emblem mark extracted without wordmark) | Kubernetes / Linux Foundation Trademark Policy ([kubernetes-sigs/gateway-api](https://github.com/kubernetes-sigs/gateway-api), Apache-2.0) |

## Modifications

- Non-square viewBoxes (`argocd.svg`, `fluxcd.svg`, `gateway-api.svg`) were centered inside square `viewBox` canvases via `<g transform="...">` for `16x16` `rune::Icon` rendering.
- Embedded `<style>` class rules (`fluxcd.svg`, `external-secrets.svg`) were inlined as explicit `fill`/`stroke` attributes so `rune` classifies each mark as a full-color SVG (`IconKind::Color`).
- Wordmark text paths were omitted from `gateway-api.svg` so only the official blue heptagon emblem renders in compact sidebar rows.
- Unused `<use xlink:href="#a"/>` duplicates were removed from `argocd.svg` so standalone parsing succeeds without `xmlns:xlink`.

All marks are used strictly to identify interoperability with their respective Kubernetes ecosystem projects and do not imply sponsorship or endorsement by The Linux Foundation or the upstream projects.
