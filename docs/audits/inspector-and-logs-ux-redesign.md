# Clustivo Inspector Drawer & Multi-Mode Pod Logs UX Redesign Specification

> **Status:** Design Audit & Implementation Blueprint (Read-Only Research Deliverable)
> **Scope:**
> 1. **Resource Detail / Inspector Drawer Redesign** — transforming the crowded, box-heavy 9-tab right drawer into a calm, scannable, kind-aware Inspector with progressive disclosure and a Wide Modal mode.
> 2. **Resizable Bottom Dock & Multi-Mode Pod Log Viewer** — replacing the non-draggable fixed-height dock and wrapped 22-control log toolbar with a verified Rune drag-to-resize dock (`160px..=82%`), `S / M / L / Max` presets, a 2-row log toolbar, and a zero-reconnect Pop-Out Log Modal (`logs-modal`).
>
> **Author:** `inspector-dock-ux`
> **Target Milestones:** Phase 1 Quick Win (`[S]`, `v0.1.1`) · Phase 2 Full Polish (`[M]`, `v0.2.0`)
> **Verified Against:** `clustivo-gui` (`inspector.rs`, `shell.rs`, `logs.rs`, `widgets.rs`, `state.rs`, `state_models.rs`, `host.rs`, `views/mod.rs`) and pinned `rune` / `rune-kit` (`18266e2`).

---

## Executive Summary

Live macOS usage of Clustivo surfaced two recurring friction points in the core Kubernetes inspect-and-debug loop:

1. **Inspector Drawer Chaos:** Clicking into a `Pod`, `Deployment`, `Service`, `Node`, `Secret`, or `PVC` opens a narrow `396px` right drawer ([widgets.rs:141](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/widgets.rs#L141)) cluttered with **9 unconditional tabs** (including dead-end `Secrets`, `Files`, and `Form` tabs on incompatible kinds), a verbose text-button header that truncates resource names, and an Overview filled with **5–7 expanded, double-bordered boxes** that show placeholder cards (`Click Refresh...`, `grafana.local`, empty `Used By`) while omitting the Kubernetes spec details engineers actually need (Container status/resources/probes, Pod Conditions, Deployment strategy/rollout status, Service endpoints, Node allocatable/taints).
2. **Non-Resizable Bottom Dock & Cramped Log Viewer:** The Bottom Dock ([shell.rs:2498-2637](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2498-L2637)) has **zero drag-to-resize handle**—only hidden `−` / `+` step buttons (`±48px`) hard-capped at `520px` ([host.rs:1653](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L1653)). Worse, the Logs toolbar ([logs.rs:68-281](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/logs.rs#L68-L281)) dumps **22+ controls into a single `.flex_wrap()` row**, wrapping to 3–4 rows (`~110px`) inside a `240px` default dock and leaving only **3–4 visible log lines**. Users also cannot pop logs out into a wide modal for deep incident triage.

| Dimension | Current Clustivo (`v0.1.0`) | Redesigned Architecture |
| :--- | :--- | :--- |
| **Inspector Tabs** | Always **9 tabs** (wraps 2–3 rows; dead-end `Secrets`/`Form`/`Files`) | **4–5 contextual tabs** per `kind`; `Form`/`Diff`/`Blame` folded into `YAML` sub-modes |
| **Inspector Header** | Verbose text buttons (`Pin Drawer`, `Minimize to Dock`), 0 quick ops | Sticky **2-row header**: Kind + Name + Health + **≤4 contextual primary actions** + `⤢` Expand Modal |
| **Overview Hierarchy** | 5–7 expanded `card_shell` boxes; missing Container/Condition/Spec detail | Flat hairline sections + `rune_kit::DescriptionList` + calm-by-default `Collapsible::ghost()` + rich per-kind specs |
| **Inspector Width Modes** | Fixed range `300..620px`, side drawer only | Resizable `360..720px` drawer + 1-click **Wide Modal (`⤢`, `1180×820`)** + Minimize-to-Dock |
| **Bottom Dock Resize** | **No drag handle**; `−`/`+` buttons capped at `520px` | Verified Rune `SplitPane::vertical` / `on_drag` top grip (`Cursor::ResizeNs`), `160px..=82%`, double-click snap, `S / M / L / Max`, persisted |
| **Pod Log Viewing Modes** | Bottom Dock only (`240px` default) | **3 seamless modes**: Resizable Bottom Dock ↔ **Pop-Out Log Modal (`logs-modal`, `1240×820`)** ↔ Maximized Dock (`82%`), zero stream reconnect |
| **Logs Toolbar** | 22+ controls in 1 `.flex_wrap()` soup (`100–130px` tall); no container picker | **2 clean semantic rows (`68px`)** + Container/Init/Sidecar `Select` + collapsible Exclude + `Clear` |

---

## §1. Inspector Drawer Pain-Point Audit (`file:line` Verified)

### 1.1 Unconditional 9-Tab Wall & Dead-End Tabs

In [inspector.rs:287-325](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L287-L325) and [state.rs:385-426](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L385-L426), the Inspector unconditionally renders all 9 `InspectorTab` variants for every Kubernetes resource:

```text
[Overview] [Form] [YAML] [Diff] [Events] [Object Map] [Files] [Secrets] [Actions]
```

- **Dead-end tabs break user trust:**
  - `Secrets` ([inspector.rs:3437-3443](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L3437-L3443)) renders `"Not a Secret Resource"` on Pods, Deployments, Services, Nodes, PVCs, ConfigMaps, and CRDs—yet occupies a top-level tab slot on every single one.
  - `Form` ([inspector.rs:1640-1645](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1640-L1645)) only supports `Deployment`, `Service`, `Ingress`, and `ConfigMap`, rendering `form.unsupported_kind` on Pods, StatefulSets, DaemonSets, Nodes, PVCs, Secrets, and CRDs.
  - `Files` ([inspector.rs:3030-3095](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L3030-L3095)) is a container exec filesystem browser meaningful only for Pods (and mounted PVCs), yet appears on Deployments, Ingresses, Roles, and Nodes.
- **Vertical chrome tax:** At default `inspector_pane` width (`396px`, [widgets.rs:141](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/widgets.rs#L141))—and worse in Vietnamese (`Tổng quan`, `Biểu Mẫu`, `So sánh`, `Sự kiện`, `Sơ Đồ Quan Hệ`, `Thao Tác`)—the `.flex_wrap()` tab bar wraps into **2–3 rows (`64–96px`)**, consuming nearly a third of vertical space together with the header before a single byte of resource data renders.

### 1.2 Header Crowding & Missing Primary Actions

Inspecting [inspector.rs:180-285](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L180-L285):

- **Header controls crowd out the resource name:** `header_controls` ([inspector.rs:180-228](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L180-L228)) places full-text buttons (`Back`, `Pin Drawer` / `Unpin Drawer`, `Minimize to Dock`, `×`) in the same horizontal row as `"{kind} / {name}"`. In a `396px` drawer, those text buttons eat `~220px`, leaving barely `~140px` for the resource title (`Pod / checkout-w…`).
- **Zero operational quick actions in the header:** Opening logs or a shell on a Pod requires switching all the way to the 9th tab (`Actions`, [inspector.rs:3746-3948](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L3746-L3948)), or knowing keyboard shortcuts (`l`, `s`).
- **Redundant badge strip:** [inspector.rs:230-251](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L230-L251) places a separate full-width badge strip row below the title/subtitle just to display status + `apiVersion` (`v1`, `apps/v1`), pushing header height to `~96–112px`.

### 1.3 Overview "Wall of Stacked Boxes" & Signal-to-Noise Inversion

Inspecting `render_overview` ([inspector.rs:543-1262](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L543-L1262)) and `collapsible_inspector_card` ([inspector.rs:1265-1289](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1265-L1289)):

1. **Every section defaults to EXPANDED inside a heavy bordered card:** `let open = !ctx.gui.collapsed_inspector_cards.contains(&scoped_id)` ([inspector.rs:1278](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1278)). Each card wraps its body in `card_shell(theme)` (`12px` padding, `8px` radius, `1px` border, elevation shadow; [views/mod.rs:163-176](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/mod.rs#L163-L176)). Worse, `render_tls_cert_card` ([inspector.rs:509](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L509)) creates a `card_shell` and is then passed *into* `collapsible_inspector_card` ([inspector.rs:943](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L943)), producing a **box inside a box** (`24px` nested padding!).
2. **Noisy inline action duplication:** Lines [736-813](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L736-L813) render a prominent top card on Pods/Deployments/Services containing `Resize In-Place` and `Intercept Traffic` buttons—duplicating the exact same buttons in `render_actions` ([inspector.rs:3864-3925](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L3864-L3925))—above bare container name chips (`app`, `envoy`) that show no image, ready state, restarts, CPU/Mem, ports, or probes.
3. **Healthy-state placeholder clutter:**
   - **Startup Latency Waterfall** ([inspector.rs:815-938](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L815-L938)) is always expanded on every Pod, even when healthy and uncomputed (`"Click Refresh to compute Pod scheduling..."`), burning `~95px` on an empty instruction box.
   - **External Links** ([inspector.rs:1093-1155](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1093-L1155)) is always expanded and fabricates hardcoded fake `https://grafana.local/...` and `https://jaeger.local/...` buttons when `gui.config.external_links` is empty.
   - **Used By** ([inspector.rs:1158-1226](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1158-L1226)) is always expanded even when empty (`"No referencing resources found"`).
4. **Metadata dump + uncollapsed label button soup:** [inspector.rs:1012-1091](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1012-L1091) repeats `Name` and `Namespace` (already shown in the header!), includes low-signal `UID` and `ResourceVersion` above `Node` and `IP`, renders every `copyable_kv_row` with a loud `⧉` button column ([inspector.rs:452-485](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L452-L485)), and dumps all labels—often 10–25 Helm/Argo/Istio labels—as uncollapsed `ButtonVariant::Ghost` rows.
5. **Missing core Kubernetes diagnostic info in Overview:** Despite having full `gui.inspector.raw_json` ([state.rs:1132](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L1132)), Overview currently renders **zero** Pod Conditions, **zero** Container specs (image/state/restarts/ports/mounts/probes/env), **zero** OwnerReferences, **zero** Deployment strategy/selector/conditions, **zero** Service clusterIP/ports/endpoints, **zero** Node capacity/allocatable/taints/OS-kernel info, and **zero** PVC capacity/accessModes/StorageClass/volume binding! Users are forced into raw YAML for everyday inspection.

### 1.4 YAML Toolbar Bloat & Narrow Drawer Squeeze

- **YAML Tab Toolbar** ([inspector.rs:1774-1953](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/inspector.rs#L1774-L1953)): Packs **10–12 buttons** (`Hide managedFields`, `Blame`, `Find`, `OpenAPI Docs`, `+ Templates`, `Neat Export`, `Save YAML`, `Ask AI`, `Dry-Run`, `Apply`, `Cancel` / `Edit YAML`) into a single `.flex_wrap()` row. At `396px`, this wraps into **3–4 rows (`~112px`)** above the YAML code view.
- **Width Ceiling & No Wide Mode:** `inspector_pane` is locked to `PaneState::new(396.0).range(300.0, 620.0)` ([widgets.rs:141](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/widgets.rs#L141)). Side-by-side Diffs, 3-Way 409 Conflict Merges, OpenAPI field docs, and long YAML manifests are severely cramped, with no option to expand the Inspector into a centered Wide Modal.

---

## §2. Smart, Scannable Inspector Drawer Redesign (Lens × Linear × OrbStack Craft)

### Design Principles

1. **Flat Hairlines, Not Box-in-Box:** Replace stacked `card_shell` borders with full-bleed surface sections divided by `1px` `h_divider(k.c.border_weak)`, reserving tinted containers strictly for **semantic alerts** (Runtime Security alerts, Pod Triage failure cards, 409 Conflicts).
2. **Use Native `rune-kit` Primitives:** Leverage `DescriptionList` (`rune-kit/src/containers/description_list.rs`) for aligned, group-selectable 2-column metadata, `Collapsible::ghost()` with `.title_with(...)` and `.trailing(...)` (`rune-kit/src/containers/collapsible.rs`) for dense progressive disclosure, `SegmentedControl::as_tabs()` (`rune-kit/src/controls/segmented.rs`) for crisp sub-mode switching, and `IconButton` with `.help(...)` + `.shortcut(...)` (`rune-kit/src/controls/actions.rs`).
3. **Calm-by-Default, Loud-on-Anomaly:** Healthy objects show a scannable summary + compact collapsible sections. Degraded objects automatically surface Triage, failing Conditions, non-zero Restarts, and Startup Waterfall bottlenecks right at the top.
4. **Zero Dead-End Tabs:** Every visible tab must do real work for the inspected `kind`.

---

### 2.1 Sticky 2-Row Inspector Header

Keep header height deterministic at **`~72px`** (down from `~110px`), pinned above the tab bar:

- **Row 1 (Identity + Window Controls, `34px`):**
  - Optional `[←]` back icon button (only when `!back_stack.is_empty()`, tooltip `"Back to {prev_name}"`).
  - Compact **Kind Pill** (`Pod`, `Deploy`, `Svc`, `Node`, `Secret`, `PVC`) using subtle accent tint.
  - **Resource Name** (`theme.ty_section`, `.truncate().shrink().min_w(0.0)`) — clicking copies the name (toast feedback) and hover `.help(...)` displays the full untruncated name.
  - **Health Status Pill** (`Running`, `CrashLoopBackOff`, `Degraded`, `Bound`, `Ready`) — inline on Row 1.
  - Compact **Window `IconButton` cluster** (all `ControlSize::Small`, `IconButtonVariant::Ghost`, `.help(...)` tooltip):
    - `⤢` **Expand to Wide Modal** (or `⤡` Dock to Side when in Wide Modal)
    - `⤓` **Minimize to Dock**
    - `📌` **Pin / Auto-close toggle** (accent-tinted when pinned)
    - `×` **Close** (`Esc`)
- **Row 2 (Context Subtitle + ≤4 Contextual Primary Actions, `30px`):**
  - Left: Muted single-line context: `prod-us-east · checkout · 4d 6h` (plus compact `PROD` / `RO` pills only when active, and `apiVersion` shown inside Summary instead of cluttering the header).
  - Right: **At most 4 contextual primary action buttons** (compact icon+short-label or icon-only at `<400px` with `.help(...)` + `.shortcut(...)`), followed by a `⋯` overflow `PopupMenu` for secondary/destructive actions:

| Resource Kind | Primary Header Actions (Max 4) | `⋯` Overflow Menu (also in `Actions` tab) |
| :--- | :--- | :--- |
| **Pod** | `Logs` (`l`) · `Shell` (`s`) · `Forward` (`f`) · `⋯` | Previous Logs (`p`), Attach, Debug Ephemeral, Resize In-Place, Intercept Traffic, Evict, Delete / Force Delete |
| **Deployment / StatefulSet / DaemonSet** | `Logs` (`l`) · `Restart` · `Scale` · `⋯` | Pause / Resume Rollout, Rollback, Intercept Traffic, Port-Forward, Delete |
| **CronJob / Job** | `Logs` (`l`) · `Trigger` *(CronJob)* · `Suspend` · `⋯` | Previous Logs, Delete |
| **Service / Ingress** | `Forward` *(Svc)* · `Intercept` *(Svc)* · `YAML` · `⋯` | Set Default IngressClass, Delete |
| **Node** | `Cordon`/`Uncordon` · `Drain` · `YAML` · `⋯` | Taints & Labels Editor, Node Shell, Ask AI |
| **Secret** | `Reveal`/`Hide` · `Edit` · `YAML` · `⋯` | Inspect TLS Certs, Delete |
| **ConfigMap / PVC / Generic CRD** | `Edit` / `Resize` *(PVC)* · `YAML` · `Ask AI` · `⋯` | Delete, Strip Finalizers |

---

### 2.2 Contextual Smart Tab Bar (4–5 Tabs Max)

Replace the 9-button wrapping soup with a **single non-wrapping tab bar** (`32px` tall) displaying only tabs relevant to `key.kind.kind`. Include live subtle count badges on `Events` (e.g., `Events (3)`, amber if Warning events exist).

| Resource Kind | Visible Tabs (4–5 max) | Where Folded Capabilities Live |
| :--- | :--- | :--- |
| **Pod** | `Overview` · `YAML` · `Events` · `Files` · `Actions` | `Diff` & `Blame` → sub-modes inside `YAML`; `Object Map` → `Relationships` section in `Overview` |
| **Deployment / StatefulSet / DaemonSet / Service / Ingress / ConfigMap** | `Overview` · `YAML` · `Events` · `Actions` | `Form` *(Deploy/Svc/Ingress/CM)*, `Diff`, `Blame` → sub-modes inside `YAML` |
| **Secret** | `Overview` · `Data` · `YAML` · `Events` · `Actions` | `Data` tab houses In-Place Secret Reveal / Per-Key Eye / UTF-8↔Base64 Edit; `TLS Cert` card surfaces inline on `Overview` when TLS |
| **PersistentVolumeClaim (PVC)** | `Overview` · `YAML` · `Events` · `Files` *(when mounted)* · `Actions` | `Resize` in header & `Actions`; `Files` shown when PVC is mounted by a Pod |
| **Node / Role / CRD / Other** | `Overview` · `YAML` · `Events` · `Actions` | `Diff` & `Blame` → inside `YAML`; Node Taints/Labels editor → collapsible section on `Overview` + `Actions` |

#### Folding `Form`, `Diff`, `Blame`, and `OpenAPI` Cleanly Inside `YAML`

Instead of 3 competing top-level tabs (`Form`, `YAML`, `Diff`) plus a 12-button YAML toolbar, the `YAML` tab opens with a **clean 2-part micro-toolbar**:

- **Left (`SegmentedControl::new(&modes, selected).fit()`):**
  - `Manifest` (read/edit YAML + FindBar `⌘F`)
  - `Form` *(only shown for `Deployment`, `Service`, `Ingress`, `ConfigMap`)*
  - `Diff` *(sub-pill toggles: `Live vs Draft` · `Cross-Resource` · `Local Git Drift` · `409 Merge`)*
  - `Blame` *(SSA `managedFields` gutter ownership view)*
- **Right (Compact icon controls + Primary Edit/Apply CTA):**
  - `[🔍 Find]` · `[📖 Schema]` (OpenAPI Docs) · `[⋯ More]` (`Hide managedFields` ✓, `Neat Export` ✓, `+ Templates`, `Save to File`, `Ask AI`) · **`[Edit]`** *(or `[Dry-Run]` + `[Apply]` + `[Cancel]` while editing)*.

#### Folding `Object Map` (`Ego Map`) Cleanly

Remove `Object Map` from the top-level tab strip. Inside `Overview → Relationships`, show:
- **Controlled By** (OwnerReference clickable breadcrumb, e.g., `ReplicaSet/checkout-api-7c9f6` → `Deployment/checkout-api`).
- **Used By** (clickable reverse-reference links, or `Orphan` pill when unreferenced orphan candidate).
- **1-click button:** `[🗺 Open Object Map (1-hop / 2-hop)]` — opens the embedded Ego Map either inline (expandable preview in Wide Modal) or directly in `ActiveView::Topology` centered on `key`.

---

### 2.3 Clean Overview Information Hierarchy (Per Resource Family)

Every Overview uses the same calm vertical rhythm:
1. **Conditional Alert Banner Zone** *(zero height when healthy)*: Runtime Security Alerts (`F-23.8`), Pod Triage Card (with `Previous Logs` CTA), or Expiring/Expired TLS warning.
2. **Compact 2-Column Summary (`rune_kit::DescriptionList`)**: `ControlSize::Small`, `label_width(108.0)`, no outer card box, subtle `dividers(false)`, selectable values, hover-reveal copy icon (`⧉`) instead of noisy permanent copy buttons on every row.
3. **Conditions Strip** *(single wrapping pill row, `~28px`)*: `Ready ✓` · `Initialized ✓` · `ContainersReady ✓` · `PodScheduled ✓` (green subtle chip when `True`, amber/crimson `status_pill` with reason tooltip when `False`/`Unknown` — never tall stacked boxes!).
4. **Kind-Specific Primary Section** *(e.g. Containers, Rollout/Pods, Endpoints, Allocatable Capacity, Secret Keys, Volume Binding)* using `Collapsible::ghost()` rows.
5. **Secondary Progressive Disclosure Sections (`Collapsible::ghost()`, collapsed by default):**
   - `Pod Startup Waterfall` *(Pod only — **auto-expanded** when Pod is Not Ready or startup > 10s; collapsed with inline duration summary `1.8s total` when healthy)*
   - `Labels & Annotations` *(collapsed by default showing counts: `Labels (6) · Annotations (4)`; expanding shows filterable/copyable `k=v` chips)*
   - `Relationships` *(Owner, Used By count, `Open Object Map` button — auto-expanded if `Orphan` or has active `Used By`)*
   - `External Links` *(collapsed by default; if `gui.config.external_links` is empty, show a single muted link `"Configure Grafana / Jaeger links in Settings…"` instead of broken `grafana.local` buttons!)*

#### Per-Kind Overview Specification Matrix

| Kind | Compact Summary (`DescriptionList`) | Conditions / Health Strip | Primary Interactive Section (Expanded) | Collapsed-by-Default Sections |
| :--- | :--- | :--- | :--- | :--- |
| **Pod** | Status · Node *(clickable)* · Pod IP · QoS Class · ServiceAccount · Restart Policy · Age · CPU / Mem live usage | `Scheduled ✓` · `Initialized ✓` · `ContainersReady ✓` · `Ready ✓` | **Containers `(2/2)`**: 1 compact row per main/sidecar/init container (`● api · 0↺ · 42m / 128Mi` + `[Logs]` `[Sh]`). Click row to expand: Image, Ports (+ 1-click `PF`), Probes (`Liveness ✓`, `Readiness ✓`), Env Vars (masked Secret refs), Volume Mounts, Requests/Limits. | Startup Waterfall *(auto-open if slow/unready)* · Volumes `(3)` · Tolerations & Affinity · Labels & Annotations · Relationships · External Links |
| **Deployment / StatefulSet / DaemonSet** | Replicas (`3/3 ready · 3 updated · 3 avail`) · Strategy (`RollingUpdate 25%/25%`) · Selector *(copyable)* · Revision `#14` · Images *(compact list)* · Age | `Available ✓` · `Progressing ✓` *(or `ReplicaFailure ✕`)* | **Pod Health & Rollout**: Compact worst-pod bar (`3 Running`, `0 Pending`, `0 Failed`, `0 Restarts`) + inline `[Scale − 3 +]` stepper + clickable Pod list (top 5, `"View all pods →"`). | Pod Template Spec (Containers/Resources) · HPA / PDB Links · Labels & Annotations · Relationships · External Links |
| **Service / Ingress** | *Service:* Type (`ClusterIP`/`LB`) · Cluster IP · External IP · Session Affinity · Ports (`80→8080/TCP` + `[PF]`) · Selector<br>*Ingress:* Class (`nginx`) · Hosts & Paths (`api.example.com/v1 → api:80`) · TLS Secrets *(clickable)* | *Service:* Endpoint health pill (`3/3 Ready Endpoints`)<br>*Ingress:* TLS Cert status pill (`Valid · 62d`) | **Endpoints / Backends**: List of target Pod IPs + Ready dot + Node name (clickable to inspect target Pod) or Ingress rule table with clickable Service/Secret links. | Labels & Annotations · Relationships (`Used By`) · External Links |
| **Node** | Roles (`control-plane` / `worker`) · Kubelet `v1.34.1` · OS / Kernel · Container Runtime (`containerd`) · Internal IP · Instance Type / Zone · Age | `Ready ✓` · `MemoryPressure ✓` · `DiskPressure ✓` · `PIDPressure ✓` | **Capacity & Allocation Bars**: Compact CPU / Memory / Pods / Ephemeral-Storage horizontal progress bars (`Requests` / `Limits` / `Allocatable`) + **Taints `(1)`** pill strip (with quick `[+ Add Taint]`). | Running Pods on Node *(top 5 + `"Filter Pods by Node →"`)* · System Info · Labels & Annotations |
| **Secret / ConfigMap** | Type (`Opaque` / `kubernetes.io/tls`) · Keys Count (`4 keys`) · Total Size (`3.2 KiB`) · Immutable (`No`) · Age | *TLS Secret:* `Valid · 62d` *(auto-expands inline TLS Cert summary: Subject, Issuer, SANs)* | **Data Keys Preview**: Compact list of keys (`DB_PASSWORD`, `tls.crt`) showing byte size + inline `[Reveal]` / `[Copy]` (auto-clear 30s for Secrets) + `[Edit Data →]` link. | Labels & Annotations · Relationships (`Used By` — shows `Orphan` pill if unused!) |
| **PersistentVolumeClaim (PVC)** | Phase (`Bound`) · Capacity (`20Gi` requested / `20Gi` bound) · StorageClass *(clickable)* · Access Modes (`RWO`) · VolumeMode (`Filesystem`) · Bound PV *(clickable)* · Age | `Bound ✓` *(or `Resizing ⟳` / `FileSystemResizePending`)* | **Disk Usage & Mounts**: Live usage progress bar (when `F-20` PVC disk metrics available, e.g., `12.4 / 20 GiB · 62%`) + **Mounted By Pods** clickable list + quick `[Resize PVC]` button. | Labels & Annotations · Relationships (`Used By`) |

---

### 2.4 Inspector Width & View Modes (`Drawer` · `Wide Modal` · `Minimized Dock`)

1. **Wider Resizable Side Drawer:**
   - Expand `GuiWidgets::inspector_pane` from `PaneState::new(396.0).range(300.0, 620.0)` ([widgets.rs:141](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/widgets.rs#L141)) to **`PaneState::new(440.0).range(360.0, 720.0).collapsed()`** (clamping to `360px` automatically when window width `≤ 1024px`).
   - Persist the user's chosen `inspector_width: Option<f32>` in `PersistedUiWorkspaceState` so dragging the drawer wider stays remembered across restarts.
2. **1-Click Expand to Wide Modal (`⤢`):**
   - Clicking `⤢` in the Inspector header (or pressing `Cmd/Ctrl+Shift+E` while Inspector is open) promotes the Inspector into a centered elevated modal (`key("inspector-wide-modal")`, `w = min(vw - 64, 1180)`, `h = min(vh - 64, 820)`) while collapsing the side `inspector_pane` cleanly so widgets are never mounted twice.
   - Inside Wide Modal mode:
     - **Overview** switches to a **2-column responsive layout** (`45%` Summary + Conditions + Relationships + Labels on left; `55%` expanded Containers + Events/Waterfall on right).
     - **YAML** renders `CodeEditor`/`CodeView` side-by-side with **OpenAPI Field Docs** or **Unified/Side-by-Side Diff** (`60% / 40%`) with zero horizontal cramping.
   - Clicking `⤡` (**Dock to Side**) or pressing `Esc` returns cleanly to the right drawer (or closes if dismissed via `×`).
3. **Minimize to Bottom Dock (`⤓`):**
   - Preserves existing `F-06.2` workflow (`MinimizeInspectorToDock`) so engineers can park multiple resources in Bottom Dock tabs.

---

### 2.5 Inspector Drawer ASCII Wireframes

#### Wireframe A: Pod Overview (`440px` Right Drawer — Healthy State)

```text
┌──────────────────────────────────────────────────────────┐
│ [Pod] checkout-api-7c9f6b8f9-x4k2p  ● Running  ⤢ ⤓ 📌 ×  │  Row 1 (34px)
│ prod-us-east · checkout · 4d 6h     [Logs][Sh][PF] [⋯]   │  Row 2 (30px)
├──────────────────────────────────────────────────────────┤
│ [Overview]   YAML   Events (2)   Files   Actions         │  Smart Tabs (5)
├──────────────────────────────────────────────────────────┤
│  Node        ip-10-0-42-18.ec2.internal              ⧉   │
│  Pod IP      10.244.3.91 · Host 10.0.42.18              │  Compact
│  Owner       ReplicaSet/checkout-api-7c9f6  ↗            │  DescriptionList
│  QoS / SA    Guaranteed · checkout-sa                    │  (zero outer box)
│  Resources   CPU 42m / 500m  ·  Mem 128Mi / 512Mi        │
├──────────────────────────────────────────────────────────┤
│  Conditions                                              │
│  [Scheduled ✓] [Initialized ✓] [ContainersReady ✓]       │  Single wrap row
│  [Ready ✓]                                               │
├──────────────────────────────────────────────────────────┤
│  ▾ Containers (2/2 Ready · 0 restarts)                   │  Collapsible::ghost
│    ▾ ● api                 42m · 128Mi    [Logs] [Sh]    │  (Expanded row)
│        Image   ghcr.io/acme/checkout:v2.14.3             │
│        Ports   8080/TCP (http) [PF] · 9090/TCP (metrics) │
│        Probes  Liveness :8080/healthz · Ready :8080/rdy  │
│        ▸ Env (14)  ·  ▸ Mounts (3)                       │
│    ▸ ● envoy-proxy [sidecar]  12m · 44Mi  [Logs] [Sh]    │  (Collapsed row)
│    ▸ ✓ db-migrate [init]      Completed (1.2s)  [Logs]   │
├──────────────────────────────────────────────────────────┤
│  ▸ Startup Waterfall                  Started in 1.8s    │  Collapsed (healthy)
│  ▸ Labels (6) & Annotations (4)                          │  Collapsed default
│  ▸ Relationships            Used by: Service/checkout    │  [🗺 Object Map]
│  ▸ External Links                        Configure…      │  Collapsed default
└──────────────────────────────────────────────────────────┘
```

*(When the Pod is degraded—e.g. `CrashLoopBackOff`—a tinted **Triage Card** with Exit Code `137 (OOMKilled)` + `[Previous Logs]` CTA mounts at the top above `DescriptionList`, the failing Condition pill turns crimson `[Ready ✕ ContainersNotReady]`, and `Startup Waterfall` auto-expands if stalled!)*

#### Wireframe B: Deployment Overview (`440px` Right Drawer)

```text
┌──────────────────────────────────────────────────────────┐
│ [Deploy] checkout-api               ● Healthy  ⤢ ⤓ 📌 ×  │
│ prod-us-east · checkout · 18d       [Logs][↻][Scale][⋯]  │
├──────────────────────────────────────────────────────────┤
│ [Overview]   YAML   Events (4)   Actions                 │  Smart Tabs (4)
├──────────────────────────────────────────────────────────┤
│  Replicas    3 / 3 ready (3 updated · 3 available)       │
│  Strategy    RollingUpdate (25% maxSurge · 25% unavail)  │
│  Revision    #14 · app=checkout-api, tier=backend        │
│  Image       ghcr.io/acme/checkout:v2.14.3               │
├──────────────────────────────────────────────────────────┤
│  Conditions  [Available ✓]  [Progressing ✓]              │
├──────────────────────────────────────────────────────────┤
│  ▾ Pods & Rollout (3 Running · 0 Restarts)   [− 3 +]     │
│    ● checkout-api-7c9f6-x4k2p   1/1  42m  128Mi   4d  →  │  Clickable rows
│    ● checkout-api-7c9f6-m8p1q   1/1  38m  124Mi   4d  →  │  (push to back_stack)
│    ● checkout-api-7c9f6-z2n7k   1/1  45m  131Mi   4d  →  │
├──────────────────────────────────────────────────────────┤
│  ▸ Pod Template Spec (2 containers · 500m / 512Mi)       │
│  ▸ HPA & PDB                    HPA: 3/10 · PDB: min 2   │
│  ▸ Labels (5) & Annotations (8)                          │
│  ▸ Relationships            Service/checkout [🗺 Map]    │
└──────────────────────────────────────────────────────────┘
```

#### Wireframe C: Inspector Wide Modal Mode (`⤢`, `1180×820`)

```text
╔══════════════════════════════════════════════════════════════════════════════╗
║ [Deploy] checkout-api  ● Healthy   prod-us-east · checkout    [⤡ Dock]  [×]  ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Overview  [YAML]  Events (4)  Actions   │  [Manifest│Form│Diff│Blame]       ║
╠══════════════════════════════════════════╧═══════════════════════════════════╣
║  🔍 Find (⌘F)  [✓ Strip managedFields]  [📖 Schema ●]  [⋯]   [Dry-Run][Apply] ║
╠══════════════════════════════════════════════╦═══════════════════════════════╣
║  1  apiVersion: apps/v1                      ║  OpenAPI v3 Schema Docs       ║
║  2  kind: Deployment                         ║  [Search fields…            ] ║
║  3  metadata:                                ║                               ║
║  4    name: checkout-api                     ║  spec.strategy.rollingUpdate  ║
║  5    namespace: checkout                    ║  type: RollingUpdateDeployment║
║  6  spec:                                    ║  Controls maxUnavailable and  ║
║  7    replicas: 3                            ║  maxSurge during zero-downtime║
║  8    strategy:                              ║  rollouts.                    ║
║  9      type: RollingUpdate                  ║                               ║
║ 10      rollingUpdate:                       ║  • maxSurge (IntOrString)     ║
║ 11        maxSurge: 25%                      ║  • maxUnavailable (IntOrStr)  ║
║ 12        maxUnavailable: 25%                ║                               ║
╠══════════════════════════════════════════════╩═══════════════════════════════╣
║  Esc to close · ⌘S Save YAML · ⌘⇧E Dock to right drawer                      ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

---

## §3. Resizable Bottom Dock & Multi-Mode Pod Log Viewer Redesign

### 3.1 Exact Root Cause Audit (`file:line` Verified)

Why users cannot drag-resize the Bottom Dock today, and why streaming logs feel cramped:

1. **Static Non-Interactive Divider ([shell.rs:179-184](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L179-L184)):**
   ```rust
   if gui.bottom_dock_open {
       center_col = center_col
           .child(h_divider(k.c.border_base))
           .child(render_bottom_dock(&ctx));
   }
   ```
   `h_divider` is a passive `1px` `a11y_hidden()` rectangle with zero pointer/drag handler, and `render_bottom_dock` fixes its height via `.h(gui.bottom_dock_height)` ([shell.rs:2624](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2624)).
2. **Clunky Step Buttons & Hard `520px` Ceiling:**
   - The only resize controls are `−` and `+` buttons stepping by `±48.0px` ([shell.rs:2572-2594](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2572-L2594)), mislabeled with `a11y.zoom_out` / `a11y.zoom_in`.
   - `GuiAction::ResizeBottomDock` in [host.rs:1652-1654](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L1652-L1654) hard-clamps height to `height.clamp(140.0, 520.0)`—ignoring viewport height and disagreeing with `restore_workspace_state` in [state.rs:2817](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L2817) (`h.clamp(140.0, 620.0)`). On a Retina MacBook or 1440p monitor, `520px` prevents users from expanding logs to fill most of the workspace.
3. **22-Control Single-Row Toolbar Soup ([logs.rs:68-281](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/logs.rs#L68-L281)):**
   - One `.flex_wrap()` row holds: title, pod cap chip, 4 severity buttons (`All`, `ERROR`, `WARN`, `INFO`), 5 since buttons (`Since:All`, `5m`, `15m`, `1h`, `24h`), 3 tail buttons (`Tail:200`, `1k`, `5k`), `spacer()`, Include `TextInput` (`140px`), Exclude `TextInput` (`130px`), search mode button, `Rollout`, `Follow`, `Stop`, `Previous`, `Timestamps`, `Wrap`, `Copy Raw Lines`, `Export`, plus `Invalid regex` pill.
   - At `1280×800` (with sidebar open, center width `~960px`), this wraps into **3–4 rows (`~105–130px`)** inside a `240px` default dock ([state.rs:2382](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L2382)). Subtracting the dock tab bar (`~34px`) and footer (`~22px`) leaves **`~60–80px` (3–4 log lines!)**.
4. **Missing Container Switcher, Clear Button & Process-Global Tail State:**
   - `LogTarget::Pod` already supports `container: Option<String>`, yet `StartLogsForKey` hardcodes `container: None` ([host.rs:1673-1677](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L1673-L1677)) and `LogDockState` ([state.rs:1394-1417](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L1394-L1417)) exposes no container/init/sidecar selector.
   - There is no `Clear` button to clear the local log buffer during live debugging.
   - `LOG_TAIL_LIMIT` is stored in a process-global `static AtomicUsize` ([logs.rs:20](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/logs.rs#L20)) instead of `LogDockState`.
5. **Cramped JSON Side Drawer:** Clicking a JSON log line opens a `320px`-wide drawer ([logs.rs:423-496](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/logs.rs#L423-L496)) squeezed into the `240px`-tall bottom dock—barely showing 5 lines of pretty-printed JSON.

---

### 3.2 Verified Rune Drag-to-Resize Specification (`rune` / `rune-kit` `18266e2`)

We audited the exact pinned `rune` and `rune-kit` crate sources (`~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/18266e2/`) to verify every API name and behavior.

> [!IMPORTANT]
> **Verified Cursor Enum Name:** In Rune (`crates/rune/src/input/cursor.rs:28-68`), the vertical resize cursor variant is **`rune::Cursor::ResizeNs`** (or `Cursor::ResizeRow`), **not** `Cursor::NsResize`. `SplitPane` uses `Cursor::ResizeNs` automatically for `SplitAxis::Vertical` (`split_pane.rs:41`).

Two 100%-verified Rune implementations exist; **Approach A (`SplitPane::vertical`) is strongly recommended**, with **Approach B (direct `El::on_drag` handle)** documented as a zero-layout-change fallback:

#### Approach A (Recommended): Native `rune_kit::shell::SplitPane::vertical`

`rune_kit::shell::SplitPane` (`rune-kit/src/shell/split_pane.rs:268-780`) is a production-hardened two-pane split already exported from `rune_kit::shell::{SplitAxis, SplitPane}`. Wrapping `main_content_el` (first) and `render_bottom_dock(&ctx)` (second) in `SplitPane::vertical` gives Clustivo **for free**:
- `6.0px` (or `5.0px`) hit-target drag handle straddling the `1.0px` divider with `Cursor::ResizeNs` and active highlight (`active_color(k.c.border_focus)`).
- **Pointer shielding** over both `main_content_el` and `bottom_dock` during active drags (`split_pane.rs:607-616`) so fast drags over tables, scrollbars, or terminal canvases never drop events or leak hover states.
- **Lost-release recovery** on window blur, cancel, or unmount (`split_pane.rs:703-707`).
- Full WAI-ARIA `role("separator")` + `Orientation::Horizontal` + optional keyboard arrow stepping (`tab_stop(true)`).
- Built-in `.on_double_press_tx(...)` for double-click snap reset!

**Verified Wiring Blueprint in `crates/clustivo-gui/src/shell.rs`:**

```rust
use rune_kit::shell::{SplitAxis, SplitPane};

// Measure available vertical span for the main + dock stack (fallback from root_size)
let center_split_h = cx
    .layout_size("clustivo-center-dock-split")
    .map(|s| s[1])
    .filter(|h| *h >= 240.0)
    .unwrap_or((root_size[1] - 118.0).max(360.0));

if gui.bottom_dock_open {
    let min_main_h = (center_split_h * 0.18).max(120.0); // allows dock up to 82% viewport height
    let min_dock_h = 160.0;
    let effective_dock_h = if gui.bottom_dock_maximized {
        (center_split_h * 0.82).max(min_dock_h)
    } else {
        gui.bottom_dock_height.clamp(min_dock_h, (center_split_h - min_main_h).max(min_dock_h))
    };
    let ratio = (1.0 - (effective_dock_h / center_split_h)).clamp(0.18, 0.85);
    let span_for_cb = center_split_h;

    let split_main_dock = SplitPane::vertical(
        ratio,
        main_content_el,
        render_bottom_dock(&ctx, center_split_h),
    )
    .key("clustivo-center-dock-split")
    .handle_key("bottom-dock-resize-handle")
    .min_sizes(min_main_h, min_dock_h)
    .divider_width(1.0)
    .handle_size(6.0)
    .divider_color(k.c.border_base)
    .active_color(k.c.border_focus)
    .label(tr(ctx.lang, "dock.resize_handle_label"))
    .help(tr(ctx.lang, "dock.resize_handle_help"))
    .tab_stop(true)
    .on_change_tx(move |s: &mut S, new_ratio: f32, tx: &mut Tx| {
        let new_h = ((1.0 - new_ratio) * span_for_cb).round();
        dispatch(s, tx, GuiAction::ResizeBottomDock {
            height: new_h,
            viewport_height: span_for_cb,
        });
    })
    .on_double_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ResetBottomDockHeight);
    })
    .build(k);

    center_col = center_col.child(
        col().w_full().grow(1.0).min_w(0.0).min_h(0.0).child(split_main_dock),
    );
} else {
    center_col = center_col.child(main_content_el);
}
```

#### Approach B (Minimal-Diff Fallback): Custom `5px` Top Drag Handle via `El::on_drag`

If Phase 1 wants to keep `render_bottom_dock` self-contained without restructuring `center_col`, Rune's `El` (`crates/rune/src/el/handlers.rs:113-135`, `crates/rune/src/input/cursor.rs:28`) supports direct drag gestures:

```rust
use rune::{Cursor, Drag, Phase, Tx, el};

let grip_active = gui.bottom_dock_dragging;
let span_for_cb = center_split_h;
let handle = el()
    .key("bottom-dock-resize-handle")
    .role("separator")
    .label(tr(lang, "dock.resize_handle_label"))
    .help(tr(lang, "dock.resize_handle_help"))
    .w_full()
    .h(5.0)
    .cursor(Cursor::ResizeNs)
    .fill(if grip_active { k.c.border_focus } else { k.c.border_base.alpha(0.35) })
    .hover_fill(k.c.border_focus.alpha(0.75))
    .on_drag(move |s: &mut S, d: &mut Drag, tx: &mut Tx| match d.phase {
        Phase::Down => {
            s.gui_mut().begin_bottom_dock_drag();
            tx.live_only();
        }
        Phase::Move => {
            // Dragging upward produces negative d.dy -> increases bottom dock height
            let start_h = s.gui().bottom_dock_drag_start_h;
            let next_h = (start_h - d.dy).round();
            tx.instant();
            dispatch(s, tx, GuiAction::ResizeBottomDock {
                height: next_h,
                viewport_height: span_for_cb,
            });
        }
        Phase::Up => {
            let cancelled = d.cancelled();
            s.gui_mut().end_bottom_dock_drag(cancelled);
            if cancelled {
                let restored = s.gui().bottom_dock_height;
                dispatch(s, tx, GuiAction::ResizeBottomDock {
                    height: restored,
                    viewport_height: span_for_cb,
                });
            }
        }
    })
    .on_double_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ResetBottomDockHeight);
    });
```

#### Height Clamping, Double-Click Snap, Presets & Persistence Rules

- **Dynamic Clamping:** `min_h = 160.0`, `max_h = (viewport_height * 0.82).max(260.0)`. Removes the hardcoded `520.0` ceiling in [host.rs:1653](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L1653) and aligns [state.rs:2817](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L2817) to `h.clamp(160.0, 1200.0)` on disk load (then clamped live to `82%` of current viewport on render).
- **Double-Click Snap Reset:** Resets to comfortable default `280.0px` (or `32%` of viewport, whichever is larger, clamped to `240..360px`) and clears `bottom_dock_maximized`.
- **Quick Size Presets in Dock Tab Bar:** Replace the `−` / `+` buttons with a sleek preset group:
  - **`S`** (`200px` — glanceable tail while scanning tables)
  - **`M`** (`320px` — balanced default for logs + table)
  - **`L`** (`55%` viewport — deep log / terminal work)
  - **`Max`** (`82%` viewport — toggles `bottom_dock_maximized`, remembering `bottom_dock_restore_height` so clicking `Max` again restores the prior height)
- **Persistence:** `PersistedUiWorkspaceState::bottom_dock_height` ([state_models.rs:2851](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state_models.rs#L2851)) persists the user's non-maximized height whenever a drag ends or a preset is clicked (debounced on drag release so SQLite isn't written at 120Hz).

---

### 3.3 Multi-Mode Pod Log Viewer Architecture

Users want flexibility depending on the task—watching logs passively while clicking Pods, or diving deep into stack traces and JSON payloads without fighting a tiny bottom strip. Support **3 first-class presentation modes** backed by a single `LogDockState`:

1. **Mode 1 — Resizable Bottom Dock (`LogsPresentationMode::Docked`, default):**
   - Renders inside `render_bottom_dock` via `views::logs::render_with_mode(ctx, LogsRenderMode::Docked)`.
   - Ideal for live tailing while navigating Pods/Deployments/Topology.
2. **Mode 2 — Pop-Out Log Modal (`LogsPresentationMode::Modal`, key `"logs-modal"`):**
   - Mounted in `shell.rs` `mount_f20_f23_and_t4_modals` ([shell.rs:3008](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L3008)) onto the root overlay `layer` with `k.elevate(..., &k.elevation.overlay)`.
   - **Responsive Dimensions:**
     - `modal_w = (root_size[0] - 64.0).clamp(640.0, 1240.0)`
     - `modal_h = (root_size[1] - 64.0).clamp(440.0, 820.0)`
   - **Dismissal & Transitions:**
     - Clicking **`Dock to Bottom` (`⤓`)** switches `logs.presentation = LogsPresentationMode::Docked`, ensures `bottom_dock_open = true`, and selects `BottomDockTab::Logs`.
     - Clicking the dimmed backdrop (`k.c.bg_deep.alpha(0.55)`) or pressing **`Esc`** (handled at top priority in `handle_key_capture`, [host.rs:8040](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L8040)) docks back to Bottom Dock (preserving the active stream!) or closes cleanly if triggered via `×`.
   - **Zero-Duplicate-Key & Zero-Reconnect Guarantee:**
     - Both Dock and Modal call the **exact same** `views::logs::render_with_mode(ctx, mode)` function, reading the exact same `gui.logs` and `gui.widgets.{log_search_edit, log_exclude_edit}`!
     - Active `LogStreamId`, buffered `VecDeque<LogLine>`, regex filters, severity filter, container filter, JSON side drawer selection, and `follow` stick-to-bottom state survive Dock ↔ Modal transitions with **zero stream restarts**.
     - **Critical Rune Invariant:** While `gui.logs.presentation == LogsPresentationMode::Modal`, the Bottom Dock's `BottomDockTab::Logs` body does **not** mount `logs::render_with_mode` (preventing duplicate `logs-dock-view` / `TextEdit` widget keys). Instead, if the user switches to the Bottom Dock's `Logs` tab while the modal is open, it renders a lightweight 1-line placeholder (`"Logs are open in Pop-Out Modal"` + `[Dock Back Here]` button); better yet, popping out to Modal auto-collapses the Bottom Dock if `Logs` was the only active concern and re-opens it on `"Dock to Bottom"`.
3. **Mode 3 — Maximized Dock (`bottom_dock_maximized = true`):**
   - 1-click `[▲]` / `[▼]` toggle expands the Bottom Dock to `82%` of the center workspace height without dimming the sidebar or inspector—ideal when comparing live logs side-by-side with the Right Inspector Drawer!

---

### 3.4 Cleaner 2-Row Logs Toolbar Redesign

Declutter [logs.rs:68-281](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/logs.rs#L68-L281) from one chaotic 22-button wrapped row (`105–130px`) into **2 deterministic, scannable rows (`68px` total)**:

#### Row 1 — Stream Target, Container & View Mode (`34px`)
1. **Target Badge:** Compact semantic pill: `Pod: checkout-api-x4k2p` or `Deploy: checkout-api (3/3 pods)` (with live streaming dot `●` green when `active_stream_id.is_some()`).
2. **Container Selector (`rune_kit::Select`):** Populated from `extract_pod_containers` + `initContainers` / native sidecars (`All`, `api`, `envoy [sidecar]`, `db-migrate [init]`). Changing container dispatches `GuiAction::SetLogContainer(Option<String>)`, restarting the stream with `LogTarget::Pod { name, container }` (already supported in `clustivo-types`!).
3. **Stream Toggles:**
   - `[Follow ●]` (accent `Submit` when following)
   - `[Timestamps]` (compact icon/label)
   - `[Previous]` (highlighted subtly if container has restarts > 0)
   - `[Tail: 200 ▾]` (`Select` / compact cycle: `200`, `1k`, `5k` — stored in `gui.logs.tail_limit`, replacing static `LOG_TAIL_LIMIT`)
   - `[Since: All ▾]` (`Select` / compact cycle: `All`, `5m`, `15m`, `1h`, `24h`)
   - *(Workload target only)* `[Rollout ●]` (hidden on single-Pod streams to save space!)
4. `spacer()`
5. **Stream & Presentation Controls (right-aligned):**
   - `[■ Stop]` *(shown/enabled only while streaming)*
   - **`[⤢ Pop Out]`** *(in Dock mode)* / **`[⤓ Dock to Bottom]`** *(in Modal mode)*
   - **`[▲ Max]`** / **`[▼ Restore]`** *(in Dock mode)*
   - **`[×]`** *(Close dock / Close modal)*

#### Row 2 — Search, Filter & Log Actions (`34px`)
1. **Search Box Group:**
   - Flexible `Include` `TextInput` (`.grow(1.0).min_w(140.0).max_w(320.0)`)
   - Inline mode pill `[Aa | /.* / | ≈]` (`Substring` / `Regex` / `Fuzzy`, tooltip shows mode)
   - Compact **`[− Exclude]`** toggle pill: collapsed by default (saving `130px` of toolbar clutter!), expands the inline Exclude regex `TextInput` when clicked or when `exclude_query` is non-empty!
   - Inline crimson badge `Invalid regex` only when compilation fails.
2. **Severity `SegmentedControl`:** `All` | `Error (12)` | `Warn (4)` (live counts computed from buffer; omits low-value `INFO` button since `All` already shows info/debug).
3. **Time Cursor Button (`[⏱ ±60s]`):** Only highlighted when `synced_time_cursor_ms.is_some()` (clicking a line's timestamp pins the synced time cursor across Logs & Timeline).
4. `spacer()`
5. **Output Utilities:** `[Wrap]` · `[Copy]` (copies raw filtered lines) · `[Export]` (atomic file save) · **`[Clear]`** (clears local `lines` buffer without stopping stream!).

---

### 3.5 Bottom Dock & Pop-Out Log Modal ASCII Wireframes

#### Wireframe D: Resizable Bottom Dock (`320px` Preset `M`, 2-Row Toolbar)

```text
  (Main Workloads Table — automatically shrinks smoothly while dragging)
══════════════════════════════════ ═══ ════════════════════════════════════════  ← 6px Drag Handle (Cursor::ResizeNs · dbl-click reset)
│ [Logs ●]  Terminal  Port Forwards (2)  Audit (14)   [S│M●│L│Max] [⤢] [×]    │  Dock Tab Bar (30px)
├──────────────────────────────────────────────────────────────────────────────┤
│ [Pod] checkout-api-x4k2p  [Container: api ▾] [Follow ●] [🕒] [Prev]          │  Logs Row 1 (34px)
│ [Tail: 200 ▾] [Since: 15m ▾]                      [■ Stop] [⤢ Modal] [▲ Max] │
├──────────────────────────────────────────────────────────────────────────────┤
│ [🔍 Search logs…         ] [/.*/] [+ Exclude] │ [All│Err 3│Warn 1] │ [Wrap]  │  Logs Row 2 (34px)
│                                                      [Copy] [Export] [Clear] │
├──────────────────────────────────────────────────────────────────────────────┤
│ 17:14:02  [checkout-api/api]  INFO  Listening on :8080 (ready)               │
│ 17:14:09  [checkout-api/api]  [JSON] {"level":"warn","msg":"slow_query"...}  │  ANSI + JSON badge
│ 17:14:11  [checkout-api/api]  ERROR upstream timeout contacting stripe-gw    │  (8–12 visible lines
│ 17:14:12  [checkout-api/api]  ERROR retry 1/3 failed: context deadline       │   even at M=320px!)
│ 17:14:15  [checkout-api/api]  INFO  circuit breaker half-open                │
├──────────────────────────────────────────────────────────────────────────────┤
│ Showing 200 of 412 matched (1,840 buffered · Tail 200)   ● streaming · api   │  Footer (22px)
└──────────────────────────────────────────────────────────────────────────────┘
```

#### Wireframe E: Pop-Out Log Modal (`logs-modal`, `1240×820`, with JSON Log Inspector Drawer)

```text
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║  ● Live Logs — Pod/checkout-api-7c9f6b8f9-x4k2p (checkout)      [⤓ Dock to Bottom]   [×]     ║
╠══════════════════════════════════════════════════════════════════════════════════════════════╣
║  [Container: api ▾] [Follow ●] [🕒 Timestamps] [Previous] [Tail: 1k ▾] [Since: 1h ▾] [■ Stop] ║
╠══════════════════════════════════════════════════════════════════════════════════════════════╣
║  [🔍 timeout|stripe      ] [/.*/] [− Exclude: healthz ] │ [All│Err 14│Warn 3] │ [Wrap][Copy] ║
║                                                                           [Export]  [Clear]  ║
╠═════════════════════════════════════════════════════════════╦════════════════════════════════╣
║ 17:14:02 [checkout-api/api] INFO  Listening on :8080        ║ JSON Log Inspector   [Copy][×] ║
║ 17:14:09 [checkout-api/api] [JSON] {"level":"warn",...}     ╠════════════════════════════════╣
║ 17:14:11 [checkout-api/api] ERROR upstream timeout stripe   ║  1  {                          ║
║ 17:14:12 [checkout-api/api] [JSON] {"level":"error",...} ◀  ║  2    "ts": "17:14:12.401Z",   ║
║ 17:14:14 [checkout-api/api] WARN  retrying connection       ║  3    "level": "error",        ║
║ 17:14:15 [checkout-api/api] ERROR context deadline exceeded ║  4    "service": "checkout",   ║
║ 17:14:18 [checkout-api/api] INFO  fallback cache served     ║  5    "upstream": "stripe-gw", ║
║ ... (35+ comfortable lines visible!) ...                    ║  6    "latency_ms": 5004,      ║
║                                                             ║  7    "trace_id": "9a8c1f2e"   ║
║                                                             ║  8  }                          ║
╠═════════════════════════════════════════════════════════════╩════════════════════════════════╣
║  Showing 1,000 of 1,420 matched (4,820 buffered · Tail 1k)      Esc: Dock to Bottom          ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
```

---

## §4. Concrete `GuiState` / `GuiAction` / `clustivo-i18n` / Phased Rollout Plan

### 4.1 State Model Additions (`crates/clustivo-gui/src/state.rs` & `state_models.rs`)

```rust
/// Presentation mode for the Resource Inspector (`§2.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InspectorPresentationMode {
    #[default]
    SideDrawer,
    WideModal,
}

/// Consolidated sub-modes inside the `YAML` Inspector tab (`§2.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InspectorYamlSubMode {
    #[default]
    Manifest,
    Form,
    Diff,
    Blame,
}

/// Presentation mode for the Pod / Workload Log Viewer (`§3.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogsPresentationMode {
    #[default]
    Docked,
    Modal,
}

/// Quick height presets for the Bottom Dock (`§3.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BottomDockPreset {
    Small,     // 200px
    Medium,    // 320px
    Large,     // 55% of center viewport height
    Maximized, // 82% of center viewport height
}

/// Container option extracted from a Pod spec for the Logs toolbar selector (`§3.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogContainerOption {
    pub name: String,
    pub is_init: bool,
    pub is_sidecar: bool,
}
```

#### Field Updates to Existing Structs

1. **`InspectorState` ([state.rs:1112](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L1112)):**
   - `pub presentation: InspectorPresentationMode` (default `SideDrawer`)
   - `pub yaml_sub_mode: InspectorYamlSubMode` (default `Manifest`)
   - `pub expanded_containers: BTreeSet<String>` (tracks expanded container detail rows in Pod Overview)
   - `pub overflow_menu_open: bool` (header `⋯` secondary actions popover)
2. **`LogDockState` ([state.rs:1394](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L1394)):**
   - `pub presentation: LogsPresentationMode` (default `Docked`)
   - `pub tail_limit: usize` (default `200`; replaces static `LOG_TAIL_LIMIT` at [logs.rs:20](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/logs.rs#L20))
   - `pub selected_container: Option<String>` (`None` = all containers)
   - `pub available_containers: Vec<LogContainerOption>`
   - `pub exclude_bar_open: bool` (collapses Exclude regex input until clicked or non-empty)
3. **`GuiState` ([state.rs:2114](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L2114)):**
   - `pub bottom_dock_height: f32` (raise default from `240.0` → `300.0` for comfortable initial readability)
   - `pub bottom_dock_maximized: bool`
   - `pub bottom_dock_restore_height: f32` (remembers non-maximized height before `Max`)
   - *(Only if Approach B custom `on_drag` is used)* `pub bottom_dock_dragging: bool`, `pub bottom_dock_drag_start_h: f32`
4. **`PersistedUiWorkspaceState` ([state_models.rs:2841](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state_models.rs#L2841)):**
   - Keep `bottom_dock_height: Option<f32>` (already serialized!)
   - Add `pub bottom_dock_maximized: bool` (default `false`, backward-compatible JSON field)
   - Add `pub inspector_width: Option<f32>` (persists `inspector_pane.width()` within `360.0..=720.0`)
5. **`GuiWidgets` ([widgets.rs:141](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/widgets.rs#L141)):**
   - Update `inspector_pane: PaneState::new(440.0).range(360.0, 720.0).collapsed()`

#### New `GuiAction` Variants (`crates/clustivo-gui/src/state.rs`)

```rust
// Bottom Dock resize & presets
ResizeBottomDock { height: f32, viewport_height: f32 }, // replaces fixed-clamp ResizeBottomDock(f32)
ResetBottomDockHeight,
SetBottomDockPreset { preset: BottomDockPreset, viewport_height: f32 },
ToggleBottomDockMaximize,

// Multi-mode Logs & Toolbar actions
SetLogsPresentation(LogsPresentationMode),
ToggleLogsModal,
SetLogContainer(Option<String>),
SetLogTailLimit(usize),
ToggleLogExcludeBar,
ClearLogBuffer,

// Smart Inspector actions
SetInspectorPresentation(InspectorPresentationMode),
ToggleInspectorWideModal,
SetInspectorYamlSubMode(InspectorYamlSubMode),
ToggleInspectorContainerRow(String),
```

#### Keyboard Shortcut & `Esc` Priority Stack (`host.rs:8040`)

Update `handle_key_capture` so `Esc` unwinds layers predictably without unexpectedly closing the wrong panel:
1. Confirmation / Dirty-YAML / Break-Glass / Pod-Resize / Intercept modals
2. **Pop-Out Log Modal** (`logs.presentation == Modal` → docks back to Bottom Dock via `SetLogsPresentation(Docked)`)
3. **Inspector Wide Modal** (`inspector.presentation == WideModal` → docks back to Side Drawer via `SetInspectorPresentation(SideDrawer)`)
4. Command Palette / Popovers
5. Unpinned Inspector Side Drawer → Close

Add discoverable shortcuts (all guarded by `!tx.text_focused()`):
- `Cmd/Ctrl+Shift+L`: Toggle Pop-Out Log Modal (`ToggleLogsModal`)
- `Cmd/Ctrl+Shift+M`: Toggle Maximize Bottom Dock (`ToggleBottomDockMaximize`)
- `Cmd/Ctrl+Shift+E`: Toggle Inspector Wide Modal (`ToggleInspectorWideModal`)

---

### 4.2 `clustivo-i18n` Key Additions (`crates/clustivo-i18n/src/tables.rs`)

All new UI strings must ship with **100% EN / VI locale parity** (enforced by `clustivo-i18n` parity tests):

| Variant | Key | English (`en`) | Vietnamese (`vi`) |
| :--- | :--- | :--- | :--- |
| `InspectorExpandModal` | `inspector.expand_modal` | `Expand to Wide View` | `Mở rộng toàn khung` |
| `InspectorDockSide` | `inspector.dock_side` | `Dock to Side` | `Thu về ngăn bên` |
| `InspectorConditions` | `inspector.conditions` | `Conditions` | `Trạng thái điều kiện` |
| `InspectorContainers` | `inspector.containers` | `Containers` | `Các Container` |
| `InspectorLabelsAnnotations` | `inspector.labels_annotations` | `Labels & Annotations` | `Nhãn & Chú thích` |
| `InspectorRelationships` | `inspector.relationships` | `Relationships` | `Quan hệ tài nguyên` |
| `InspectorOpenObjectMap` | `inspector.open_object_map` | `Open Object Map` | `Mở sơ đồ quan hệ` |
| `InspectorTabData` | `inspector.data` | `Data` | `Dữ liệu` |
| `InspectorYamlModeManifest` | `inspector.yaml_mode_manifest` | `Manifest` | `Manifest` |
| `InspectorYamlModeBlame` | `inspector.yaml_mode_blame` | `Blame` | `Nguồn sửa` |
| `InspectorConfigureLinks` | `inspector.configure_links` | `Configure deep links in Settings…` | `Cấu hình liên kết ngoài trong Cài đặt…` |
| `DockResizeHandleLabel` | `dock.resize_handle_label` | `Resize bottom dock` | `Kéo đổi chiều cao khung dưới` |
| `DockResizeHandleHelp` | `dock.resize_handle_help` | `Drag to resize · Double-click to reset` | `Kéo để đổi cỡ · Nhấp đúp để đặt lại` |
| `DockMaximize` | `dock.maximize` | `Maximize Dock` | `Phóng to khung dưới` |
| `DockRestore` | `dock.restore` | `Restore Dock Size` | `Khôi phục cỡ khung dưới` |
| `LogsPopOutModal` | `logs.pop_out_modal` | `Pop Out Modal` | `Mở dạng cửa sổ nổi` |
| `LogsDockToBottom` | `logs.dock_to_bottom` | `Dock to Bottom` | `Gắn xuống khung dưới` |
| `LogsAllContainers` | `logs.all_containers` | `All containers` | `Tất cả container` |
| `LogsClear` | `logs.clear` | `Clear` | `Xóa` |
| `LogsExcludeToggle` | `logs.exclude_toggle` | `Exclude` | `Loại trừ` |
| `LogsPoppedOutNotice` | `logs.popped_out_notice` | `Logs are open in Pop-Out Modal` | `Nhật ký đang mở ở cửa sổ nổi` |

---

### 4.3 Phased Rollout Plan

#### Phase 1 `[S]` — Immediate `v0.1.1` Quick Win (Highest User Impact, Minimal Risk)

1. **Resizable Bottom Dock (`shell.rs`, `host.rs`, `state.rs`):**
   - Wire `SplitPane::vertical` (Approach A) around `main_content_el` + `render_bottom_dock` with `6px` drag handle, `Cursor::ResizeNs`, live `160px..=82%` clamping (removing the `520px` cap in `host.rs:1653`), double-click snap reset, `S / M / L / Max` preset controls, and persisted `bottom_dock_height` / `bottom_dock_maximized`.
2. **Pop-Out Log Modal (`shell.rs`, `views/logs.rs`, `host.rs`):**
   - Extract `views::logs::render_with_mode(ctx, LogsRenderMode)` and mount `logs-modal` (`min(vw - 64, 1240) × min(vh - 64, 820)`) in `mount_f20_f23_and_t4_modals`.
   - Wire `Pop Out Modal (⤢)` ↔ `Dock to Bottom (⤓)` + `Esc` / backdrop click-outside, ensuring bottom dock hides or shows a placeholder while modal is active (zero duplicate widget keys, zero stream reconnects).
   - Move `LOG_TAIL_LIMIT` into `LogDockState::tail_limit` and add `Clear` buffer button.
3. **Inspector Overview Immediate Declutter (`views/inspector.rs`, `widgets.rs`):**
   - Widen `inspector_pane` to `PaneState::new(440.0).range(360.0, 720.0).collapsed()`.
   - Remove the double-nested `card_shell` around `render_tls_cert_card` and replace stacked Overview `card_shell` boxes with hairline dividers + `rune_kit::DescriptionList` for Metadata.
   - Change default collapse policy for noisy sections: collapse `startup_waterfall` (when healthy), `labels_annotations`, `external_links` (suppress fake `grafana.local` buttons when unconfigured), and empty `used_by` by default.
   - Add single-row **Conditions Pill Strip** + expandable **Container Summary Rows** (ready dot, restarts, image, CPU/Mem, inline `Logs`/`Sh`) on Pod Overview.

#### Phase 2 `[M]` — Full Polish (`v0.2.0`)

1. **Contextual Smart Inspector Tabs & Sticky 2-Row Header:**
   - Replace the 9-tab wall with the 4–5 kind-aware smart tab strip (eliminating dead-end `Secrets`, `Form`, and `Files` tabs).
   - Implement the sticky 2-row header with ≤4 contextual primary icon actions + `⋯` `PopupMenu` + `⤢` **Inspector Wide Modal** (`1180×820`) with 2-column Overview and side-by-side YAML/Schema/Diff.
   - Consolidate `Manifest | Form | Diff | Blame` into a `SegmentedControl` inside the `YAML` tab and replace the permanent `Object Map` tab with the Overview `Relationships` card + 1-click Ego Map launcher.
2. **Rich Per-Kind Overview Parity:**
   - Ship dedicated Overview layouts for **Deployment/Workload** (rollout pod strip + inline scale stepper), **Service/Ingress** (endpoints/backends + 1-click PF), **Node** (CPU/Mem/Pod allocation bars + taints strip), **Secret/ConfigMap** (inline key preview + TLS summary), and **PVC** (disk usage bar + mounted Pods).
3. **Full 2-Row Logs Toolbar Overhaul:**
   - Implement the clean 2-row toolbar (`68px`) with real `Select` Container/Init/Sidecar switcher wired to `LogTarget::Pod { container }`, collapsible Exclude regex box, and live severity count pills (`All | Err N | Warn N`).

---

### 4.4 Verification & Narrow-Pane Audit Checklist

All Phase 1 and Phase 2 implementations must add focused, parallel-safe headless `nextest` tests (each `<30s`, zero `std::thread::sleep`, per `AGENTS.md`):

- **Narrow-Pane (`960×620`) & Wide (`1440×900`) Zero-Overflow Audits:**
  - Verify `inspector-drawer` renders with zero horizontal text clipping/overlap on `Pod`, `Deployment`, `Service`, `Node`, `Secret`, and `PVC` in both `en` and `vi` locales at `360px` and `440px` widths.
  - Verify `clustivo-bottom-dock` drag handle (`bottom-dock-resize-handle`) responds to `Drag` (`Phase::Down` → `Move` → `Up`) and clamps cleanly to `160px..=82%` at `960×620` and `1440×900`, and `double_press` resets height.
  - Verify `logs-modal` opens without duplicate `logs-dock-view` keys, preserves buffered lines/search query/JSON drawer state across `Docked → Modal → Docked`, and docks back on `Esc`.
- **Standard CI Verification Gates:**
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings`
  - `cargo nextest run --workspace --locked --profile ci --no-input-handler`
  - `cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler`
