//! Dedicated Flux Operator Web UI helpers (`FL-01`, `FL-04`, `FL-08`):
//! - `FL-01`: Flux Controller Health & Distribution Strip (from `FluxReport`/`FluxInstance` +
//!   agentless `flux-system` Deployment fallback, clicking opens controller Pod Logs)
//! - `FL-04`: Interactive Full-Stack GitOps DAG Canvas (`ZoomPan`: `Source -> Reconciler ->
//!   Managed Workloads -> Pods` with `dependsOn` dashed amber edges & failure propagation)
//! - `FL-08`: Search, status chip matching, and wildcard + `!exclude` / `-exclude` Event filter

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

thread_local! {
    static FLUX_DAG_LAYOUT_CACHE: RefCell<Option<(u64, Rc<FluxDagLayout>)>> =
        const { RefCell::new(None) };
}

fn flux_lineage_fingerprint(lineage: &FluxLineageGraph) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    lineage.nodes.len().hash(&mut h);
    lineage.edges.len().hash(&mut h);
    for n in &lineage.nodes {
        n.id.hash(&mut h);
        n.name.hash(&mut h);
        n.namespace.hash(&mut h);
        n.kind.hash(&mut h);
        std::mem::discriminant(&n.tier).hash(&mut h);
    }
    for e in &lineage.edges {
        e.from_id.hash(&mut h);
        e.to_id.hash(&mut h);
        e.relation.hash(&mut h);
    }
    h.finish()
}

fn cached_flux_dag_layout(lineage: &FluxLineageGraph) -> Rc<FluxDagLayout> {
    let fp = flux_lineage_fingerprint(lineage);
    FLUX_DAG_LAYOUT_CACHE.with(|cache| {
        let mut slot = cache.borrow_mut();
        if let Some((cached_fp, ref layout)) = *slot
            && cached_fp == fp
        {
            return Rc::clone(layout);
        }
        let built = Rc::new(compute_flux_dag_layout(lineage));
        *slot = Some((fp, Rc::clone(&built)));
        built
    })
}

use clustivo_i18n::{format_bytes, tr, tr_fmt};
use clustivo_types::{
    FluxDashboardReport, FluxEventRow, FluxLineageGraph, FluxLineageNode, FluxLineageTier,
    HealthLevel, ObjectKey, ResourceKindRef, ResourceUid,
};
use rune::{Color, El, Icon, LineCap, Shape, Tx, canvas, col, el, icon, row, spacer, text};
use rune_kit::zoom_pan::Canvas;
use rune_kit::{Button, ButtonVariant, ControlSize, StateColors};

use crate::components::status::{StatusGlyph, classify_status_glyph, status_pill};
use crate::host::GuiHost;
use crate::state::{ActiveView, FluxStatusFilter, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, radius};
use crate::views::{ViewRenderCtx, card_shell, chip_pill};

static ICON_ARROW_UP_RIGHT: Icon = Icon {
    name: "clustivo-flux-dag-open",
    view: 16.0,
    body: r#"<path d="M5.2 10.8L10.8 5.2M6.2 5.2H10.8V9.8" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Computed bounding box for a single node on the Flux GitOps DAG canvas (`FL-04`).
#[derive(Clone, Debug, PartialEq)]
pub struct FluxDagNodePos {
    pub id: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub tier: FluxLineageTier,
}

/// Computed header metadata for one populated tier lane in the DAG canvas (`FL-04`).
#[derive(Clone, Debug, PartialEq)]
pub struct FluxDagLaneHeader {
    pub tier: FluxLineageTier,
    pub label: &'static str,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub count: usize,
}

/// Complete deterministic 4-tier left-to-right layout for a [`FluxLineageGraph`] (`FL-04`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FluxDagLayout {
    pub nodes: Vec<FluxDagNodePos>,
    pub lanes: Vec<FluxDagLaneHeader>,
    pub content_size: [f32; 2],
}

/// Computes deterministic left-to-right column positions (`Sources -> Reconcilers -> Workloads ->
/// Pods`) for the GPU `ZoomPan` DAG canvas (`FL-04`).
#[must_use]
pub fn compute_flux_dag_layout(lineage: &FluxLineageGraph) -> FluxDagLayout {
    const NODE_W: f32 = 220.0;
    const NODE_H: f32 = 76.0;
    const LANE_GAP: f32 = 64.0;
    const NODE_GAP_Y: f32 = 16.0;
    const PAD_X: f32 = 24.0;
    const PAD_Y: f32 = 20.0;
    const HEADER_H: f32 = 34.0;

    let tiers = [
        (FluxLineageTier::Source, "SOURCES"),
        (FluxLineageTier::Reconciler, "RECONCILERS"),
        (FluxLineageTier::Workload, "WORKLOADS"),
        (FluxLineageTier::Pod, "PODS"),
    ];

    let mut grouped: Vec<(FluxLineageTier, &'static str, Vec<&FluxLineageNode>)> = Vec::new();
    for (tier, label) in tiers {
        let mut items: Vec<&FluxLineageNode> =
            lineage.nodes.iter().filter(|n| n.tier == tier).collect();
        if !items.is_empty() {
            items.sort_by(|a, b| {
                a.namespace
                    .cmp(&b.namespace)
                    .then_with(|| a.kind.cmp(&b.kind))
                    .then_with(|| a.name.cmp(&b.name))
            });
            grouped.push((tier, label, items));
        }
    }

    let mut nodes = Vec::with_capacity(lineage.nodes.len());
    let mut lanes = Vec::with_capacity(grouped.len());
    let mut max_y = 320.0_f32;
    let mut max_x = 640.0_f32;

    for (lane_idx, (tier, label, items)) in grouped.iter().enumerate() {
        let lane_x = PAD_X + (lane_idx as f32) * (NODE_W + LANE_GAP);
        let mut cursor_y = PAD_Y + HEADER_H + 10.0;
        for node in items {
            nodes.push(FluxDagNodePos {
                id: node.id.clone(),
                x: lane_x,
                y: cursor_y,
                w: NODE_W,
                h: NODE_H,
                tier: *tier,
            });
            cursor_y += NODE_H + NODE_GAP_Y;
        }
        let lane_h = (cursor_y - PAD_Y).max(160.0);
        lanes.push(FluxDagLaneHeader {
            tier: *tier,
            label,
            x: lane_x - 10.0,
            y: PAD_Y,
            w: NODE_W + 20.0,
            h: lane_h,
            count: items.len(),
        });
        max_x = max_x.max(lane_x + NODE_W + PAD_X + 16.0);
        max_y = max_y.max(cursor_y + PAD_Y);
    }

    FluxDagLayout {
        nodes,
        lanes,
        content_size: [max_x.max(680.0), max_y.max(320.0)],
    }
}

/// Evaluates wildcard (`*`) case-insensitive substring matching (`FL-08`).
#[must_use]
pub fn wildcard_match_ci(haystack: &str, pattern: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    if p.is_empty() {
        return true;
    }
    if !p.contains('*') {
        return h.contains(&p);
    }
    let parts: Vec<&str> = p.split('*').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }
    let mut pos = 0usize;
    for part in parts {
        if let Some(found) = h[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

/// Evaluates a Flux Event against search/exclusion tokens (`!ReconciliationSucceeded`,
/// `-helm-controller`, wildcard `*`), `warnings_only`, and optional `kind_filter` (`FL-08`).
#[must_use]
pub fn flux_event_matches_filter(
    ev: &FluxEventRow,
    query: &str,
    warnings_only: bool,
    kind_filter: Option<&str>,
) -> bool {
    if warnings_only
        && !ev.event_type.eq_ignore_ascii_case("warning")
        && !ev.event_type.eq_ignore_ascii_case("error")
    {
        return false;
    }
    if let Some(kf) = kind_filter
        && !kf.is_empty()
        && !ev.involved_kind.eq_ignore_ascii_case(kf)
    {
        return false;
    }
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return true;
    }
    let combined = format!(
        "{} {} {} {} {} {} {}",
        ev.event_type,
        ev.reason,
        ev.involved_kind,
        ev.involved_namespace.as_deref().unwrap_or(""),
        ev.involved_name,
        ev.message,
        ev.actor.as_deref().unwrap_or(""),
    );
    for token in trimmed.split_whitespace() {
        if let Some(neg) = token.strip_prefix('!').or_else(|| token.strip_prefix('-')) {
            if !neg.is_empty() && wildcard_match_ci(&combined, neg) {
                return false;
            }
        } else if !wildcard_match_ci(&combined, token) {
            return false;
        }
    }
    true
}

/// Evaluates a Flux or Argo CD item against free-text search (with `!exclude` support) and
/// [`FluxStatusFilter`] chip (`FL-08`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn flux_item_matches_search_and_status(
    name: &str,
    namespace: &str,
    revision: &str,
    message: Option<&str>,
    status: &str,
    health: HealthLevel,
    suspended: bool,
    is_favorite: bool,
    query: &str,
    filter: FluxStatusFilter,
) -> bool {
    let lower_st = status.to_ascii_lowercase();
    let is_failing = !suspended
        && (health == HealthLevel::Error
            || lower_st.contains("fail")
            || lower_st.contains("error")
            || lower_st.contains("degrad")
            || lower_st.contains("outofsync")
            || lower_st.contains("missing"));
    let is_reconciling = !suspended
        && (health == HealthLevel::Pending
            || lower_st.contains("reconcil")
            || lower_st.contains("progress")
            || lower_st.contains("unknown"));
    let is_ready = !suspended
        && !is_failing
        && (health == HealthLevel::Healthy
            || lower_st.contains("ready")
            || lower_st.contains("sync")
            || lower_st.contains("healthy"));

    let status_ok = match filter {
        FluxStatusFilter::All => true,
        FluxStatusFilter::Failing => is_failing,
        FluxStatusFilter::Reconciling => is_reconciling,
        FluxStatusFilter::Suspended => suspended,
        FluxStatusFilter::Ready => is_ready,
        FluxStatusFilter::Favorites => is_favorite,
    };
    if !status_ok {
        return false;
    }

    let trimmed = query.trim();
    if trimmed.is_empty() {
        return true;
    }
    let combined = format!(
        "{namespace}/{name} {name} {namespace} {revision} {status} {}",
        message.unwrap_or("")
    );
    for token in trimmed.split_whitespace() {
        if let Some(neg) = token.strip_prefix('!').or_else(|| token.strip_prefix('-')) {
            if !neg.is_empty() && wildcard_match_ci(&combined, neg) {
                return false;
            }
        } else if !wildcard_match_ci(&combined, token) {
            return false;
        }
    }
    true
}

fn lane_display_label(lang: clustivo_types::Language, tier: FluxLineageTier) -> &'static str {
    match tier {
        FluxLineageTier::Source => tr(lang, "flux.dag_lane_sources"),
        FluxLineageTier::Reconciler => tr(lang, "flux.dag_lane_reconcilers"),
        FluxLineageTier::Workload => tr(lang, "flux.dag_lane_workloads"),
        FluxLineageTier::Pod => tr(lang, "flux.dag_lane_pods"),
    }
}

/// Renders the `FL-01` Flux Controller Health & Distribution Strip (click opens controller logs!).
pub fn render_controller_health_strip<S: GuiHost>(
    report: &FluxDashboardReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> Option<El> {
    if report.controllers.is_empty() && report.distribution.is_none() {
        return None;
    }
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cid = report.cluster_id.clone();

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "flux.controllers_title"))
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .shrink_by(0.0),
        );

    if let Some(dist) = &report.distribution {
        let ver_badge = if !dist.version.is_empty() && !dist.managed_by.is_empty() {
            format!("Flux {} · {}", dist.version, dist.managed_by)
        } else if !dist.version.is_empty() {
            format!("Flux {}", dist.version)
        } else if !dist.managed_by.is_empty() {
            format!("Flux · {}", dist.managed_by)
        } else {
            String::new()
        };
        if !ver_badge.is_empty() {
            header = header.child(status_pill(
                &ver_badge,
                StatusGlyph::CircleFilled,
                theme.k8s.running,
                theme,
            ));
        }
        if dist.total_artifact_bytes > 0 {
            let size_str = format_bytes(lang, dist.total_artifact_bytes);
            header = header.child(chip_pill(
                &tr_fmt(lang, "flux.artifacts_chip", &[("size", &size_str)]),
                theme,
            ));
        }
        if let Some(sync_path) = &dist.sync_path {
            let sync_st = dist
                .sync_status
                .as_deref()
                .unwrap_or(tr(lang, "compare.status_synced"));
            header = header.child(chip_pill(
                &tr_fmt(
                    lang,
                    "flux.root_sync_chip",
                    &[("path", sync_path), ("status", sync_st)],
                ),
                theme,
            ));
        }
    }

    let mut pills_row = row()
        .key("flux-controller-pills")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();

    for (idx, ctrl) in report.controllers.iter().enumerate() {
        let dot_color = match ctrl.health {
            HealthLevel::Healthy => theme.k8s.running.fg,
            HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending.fg,
            HealthLevel::Error => theme.k8s.failed.fg,
            HealthLevel::Unknown => theme.k8s.neutral.fg,
        };
        let short_name = ctrl.name.strip_suffix("-controller").unwrap_or(&ctrl.name);
        let ver_suffix = if ctrl.version.is_empty() {
            String::new()
        } else {
            format!(" {}", ctrl.version)
        };
        let label = format!(
            "{short_name} {}/{}{ver_suffix}",
            ctrl.ready_replicas, ctrl.desired_replicas
        );

        let log_key = if let Some(pod_name) = &ctrl.pod_name {
            ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::pod(),
                namespace: Some(ctrl.namespace.clone()),
                name: pod_name.clone(),
                uid: ResourceUid::default(),
            }
        } else {
            ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::deployment(),
                namespace: Some(ctrl.namespace.clone()),
                name: ctrl.name.clone(),
                uid: ResourceUid::default(),
            }
        };

        let pill = row()
            .key(format!("flux-ctrl-pill-{idx}-{}", ctrl.name))
            .role("button")
            .label(tr_fmt(
                lang,
                "flux.open_ctrl_logs_a11y",
                &[("name", &ctrl.name)],
            ))
            .help(tr_fmt(
                lang,
                "flux.open_ctrl_logs_help",
                &[
                    ("name", &ctrl.name),
                    ("source", &ctrl.source),
                    ("status", &ctrl.status),
                ],
            ))
            .px(8.0)
            .py(4.0)
            .gap(5.0)
            .radius(5.0)
            .center_y()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::StartLogsForKey {
                        key: log_key.clone(),
                        previous: false,
                    },
                );
            })
            .child(
                el().size(7.0, 7.0)
                    .radius(3.5)
                    .fill(dot_color)
                    .a11y_hidden(),
            )
            .child(
                text(label)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .shrink_by(0.0),
            );
        pills_row = pills_row.child(pill);
    }

    let mut strip = card_shell(theme)
        .key("flux-controller-health-strip")
        .gap(8.0)
        .child(header);
    if !report.controllers.is_empty() {
        strip = strip.child(pills_row);
    }
    Some(strip)
}

/// Renders the `FL-04` Interactive Full-Stack GitOps DAG Canvas (`ZoomPan`: `Source -> Reconciler
/// -> Workloads -> Pods`) with `dependsOn` dashed amber edges & downstream failure propagation.
pub fn render_flux_dag_canvas<S: GuiHost>(
    report: &FluxDashboardReport,
    canvas_height: f32,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let lineage = &report.lineage;

    if lineage.nodes.is_empty() {
        return card_shell(theme).key("flux-dag-empty").child(
            text(tr(lang, "flux.dag_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    let layout = cached_flux_dag_layout(lineage);
    let pos_by_id: HashMap<&str, &FluxDagNodePos> =
        layout.nodes.iter().map(|p| (p.id.as_str(), p)).collect();
    let node_by_id: BTreeMap<&str, &FluxLineageNode> =
        lineage.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let focus_anchor = gui
        .flux_dag_hovered_node_id
        .as_deref()
        .or(gui.flux_dag_selected_node_id.as_deref());
    let focus_set: Option<BTreeSet<String>> =
        focus_anchor.map(|anchor| compute_connected_lineage(lineage, anchor));

    // Layer 1: Lane frames & directed cubic Bezier connectors
    let mut shape = Shape::new();
    for lane in &layout.lanes {
        shape = shape
            .rounded_rect(
                [lane.x, lane.y, lane.w, lane.h],
                8.0,
                k.c.layer_01.alpha(0.55),
            )
            .stroke_with(
                vec![
                    [lane.x, lane.y],
                    [lane.x + lane.w, lane.y],
                    [lane.x + lane.w, lane.y + lane.h],
                    [lane.x, lane.y + lane.h],
                ],
                true,
                1.0,
                LineCap::Round,
                k.c.border_weak.alpha(0.75),
            );
    }

    for edge in &lineage.edges {
        let (Some(from_p), Some(to_p)) = (
            pos_by_id.get(edge.from_id.as_str()),
            pos_by_id.get(edge.to_id.as_str()),
        ) else {
            continue;
        };
        let is_dep = edge.relation == "depends_on";
        let from_broken = node_by_id.get(edge.from_id.as_str()).is_some_and(|n| {
            n.health == HealthLevel::Error || n.suspended || n.downstream_impacted
        });
        let active = focus_set
            .as_ref()
            .is_none_or(|s| s.contains(&edge.from_id) && s.contains(&edge.to_id));

        let base_col = if from_broken {
            theme.k8s.failed.fg
        } else if is_dep {
            theme.k8s.pending.fg
        } else if edge.relation == "manages" || edge.relation == "owns" {
            theme.k8s.running.fg
        } else {
            k.c.text_accent
        };
        let col = if active {
            base_col
        } else {
            base_col.alpha(0.14)
        };

        let (p0, p1) = if (from_p.x - to_p.x).abs() < 4.0 {
            // Same-lane dependency (e.g. Kustomization dependsOn Kustomization): bow right
            (
                [from_p.x + from_p.w, from_p.y + from_p.h * 0.5],
                [to_p.x + to_p.w, to_p.y + to_p.h * 0.5],
            )
        } else {
            (
                [from_p.x + from_p.w, from_p.y + from_p.h * 0.5],
                [to_p.x, to_p.y + to_p.h * 0.5],
            )
        };

        let pts = sample_dag_curve(p0, p1, (from_p.x - to_p.x).abs() < 4.0);
        // Compute curve tangent at destination BEFORE moving `pts` into `stroke_with`.
        let tangent = pts
            .len()
            .checked_sub(2)
            .map(|i| {
                let prev = pts[i];
                let tip = pts[i + 1];
                (tip[0] - prev[0], tip[1] - prev[1])
            })
            .unwrap_or((p1[0] - p0[0], p1[1] - p0[1]));
        if is_dep {
            // Dashed amber polyline for `dependsOn`
            for seg in pts.chunks(2) {
                if seg.len() == 2 {
                    shape = shape.stroke_with(seg.to_vec(), false, 1.8, LineCap::Round, col);
                }
            }
        } else {
            shape = shape.stroke_with(pts, false, 1.8, LineCap::Round, col);
        }

        // Arrowhead at p1 aligned to curve tangent
        let (dx, dy) = tangent;
        if dx != 0.0 || dy != 0.0 {
            let len = (dx * dx + dy * dy).sqrt().max(1.0);
            let ux = dx / len;
            let uy = dy / len;
            let tip = p1;
            let a = [tip[0] - ux * 8.0 - uy * 4.0, tip[1] - uy * 8.0 + ux * 4.0];
            let b = [tip[0] - ux * 8.0 + uy * 4.0, tip[1] - uy * 8.0 - ux * 4.0];
            shape = shape.triangles([tip, a, b], [col]);
        }
    }

    let mut stage = el()
        .key("flux-dag-stage")
        .size(layout.content_size[0], layout.content_size[1])
        .child(
            canvas(shape)
                .size(layout.content_size[0], layout.content_size[1])
                .absolute(0.0, 0.0),
        );

    // Lane header labels
    for lane in &layout.lanes {
        stage = stage.child(
            row()
                .key(format!("flux-dag-lane-{}", lane.label))
                .absolute(lane.x + 10.0, lane.y + 8.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(lane_display_label(lang, lane.tier))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                )
                .child(chip_pill(&lane.count.to_string(), theme)),
        );
    }

    // Layer 2: Interactive node cards inside the zoomed canvas space
    for pos in &layout.nodes {
        let Some(node) = node_by_id.get(pos.id.as_str()) else {
            continue;
        };
        let is_selected = gui.flux_dag_selected_node_id.as_deref() == Some(node.id.as_str());
        let in_focus = focus_set.as_ref().is_none_or(|s| s.contains(&node.id));
        let colors = dag_node_colors(node, theme);
        let border_col = if is_selected {
            k.c.text_accent
        } else if node.health == HealthLevel::Error || node.downstream_impacted {
            theme.k8s.failed.fg
        } else if node.suspended {
            theme.k8s.pending.fg
        } else {
            colors.border
        };

        let sel_id = node.id.clone();
        let hover_id = node.id.clone();
        let inspect_key = node.key.clone();
        let dbl_key = node.key.clone();

        let mut top_row = row()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .center_y()
            .child(chip_pill(&short_flux_kind(&node.kind), theme))
            .child(status_pill(
                &node.status,
                if node.suspended {
                    StatusGlyph::Square
                } else {
                    classify_status_glyph(&node.status, node.health)
                },
                colors,
                theme,
            ));
        if node.downstream_impacted && node.health != HealthLevel::Error {
            top_row = top_row.child(status_pill(
                tr(lang, "flux.impacted"),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }

        let mut card = col()
            .key(format!("flux-dag-node-{}", sanitize_dag_key(&node.id)))
            .role("button")
            .label(format!("{} {}/{}", node.kind, node.namespace, node.name))
            .absolute(pos.x, pos.y)
            .size(pos.w, pos.h)
            .padding(8.0)
            .gap(3.0)
            .radius(7.0)
            .fill(k.c.layer_02)
            .border(
                if is_selected || node.health == HealthLevel::Error || node.downstream_impacted {
                    1.6
                } else {
                    1.0
                },
                border_col,
            )
            .opacity(if in_focus { 1.0 } else { 0.25 })
            .on_hover_change(move |s: &mut S, hovered: bool, tx: &mut Tx| {
                let target = if hovered {
                    Some(hover_id.clone())
                } else if s.gui().flux_dag_hovered_node_id.as_deref() == Some(hover_id.as_str()) {
                    None
                } else {
                    return;
                };
                dispatch(s, tx, GuiAction::SetFluxDagHoveredNode(target));
            })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::SetFluxDagSelectedNode(Some(sel_id.clone())),
                );
            })
            .on_double_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: dbl_key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .child(top_row)
            .child(
                text(format!("{}/{}", node.namespace, node.name))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            );

        let sub_text = if !node.detail.trim().is_empty() {
            node.detail.clone()
        } else {
            node.kind.clone()
        };
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .center_y()
                .child(
                    text(sub_text)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    row()
                        .key(format!("flux-dag-open-{}", sanitize_dag_key(&node.id)))
                        .role("button")
                        .label(tr_fmt(
                            lang,
                            "flux.inspect_named_a11y",
                            &[("name", &node.name)],
                        ))
                        .help(tr(lang, "flux.inspect_resource_help"))
                        .size(22.0, 22.0)
                        .shrink_by(0.0)
                        .center()
                        .radius(radius::SM)
                        .focus_ring(2.0, 1.0, k.c.border_focus)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: inspect_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .child(
                            icon(&ICON_ARROW_UP_RIGHT, 13.0)
                                .color(k.c.text_muted)
                                .a11y_hidden(),
                        ),
                ),
        );

        stage = stage.child(card);
    }

    let avail_w = if gui.inspector.open {
        (ctx.topology_pane_size[0] - ctx.inspector_width).max(360.0)
    } else {
        ctx.topology_pane_size[0].max(360.0)
    };
    let pane = [avail_w, canvas_height.max(260.0)];
    let zoom_canvas = Canvas::new(
        |s: &mut S| &mut s.gui_mut().widgets.flux_dag_zoom,
        layout.content_size,
        stage,
    )
    .key("flux-dag-zoom-pan")
    .label(tr(lang, "flux.dag_canvas_label"))
    .padding(16.0)
    .min_scale(0.25)
    .max_scale(2.2)
    .build(&gui.widgets.flux_dag_zoom, pane);

    let toolbar = row()
        .key("flux-dag-toolbar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &tr_fmt(
                lang,
                "flux.nodes_count",
                &[("count", &lineage.nodes.len().to_string())],
            ),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "flux.edges_count",
                &[("count", &lineage.edges.len().to_string())],
            ),
            theme,
        ))
        .child(legend_dot(
            tr(lang, "flux.legend_source_manages"),
            k.c.text_accent,
            theme,
        ))
        .child(legend_dot(
            tr(lang, "flux.legend_depends_on"),
            theme.k8s.pending.fg,
            theme,
        ))
        .child(legend_dot(
            tr(lang, "flux.legend_failed_impacted"),
            theme.k8s.failed.fg,
            theme,
        ))
        .child(spacer())
        .child(
            Button::new(tr(lang, "flux.reset_view"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetFluxDagZoom);
                })
                .build(k)
                .key("flux-dag-reset-btn"),
        )
        .child(
            Button::new(tr(lang, "flux.open_full_map"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
                })
                .build(k)
                .key("flux-dag-full-map-btn"),
        );

    col()
        .key("flux-dag-canvas-card")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(toolbar)
        .child(
            col()
                .key("flux-dag-canvas-frame")
                .w_full()
                .h(canvas_height)
                .min_w(0.0)
                .radius(8.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_weak)
                .clip_soft(0.0)
                .child(zoom_canvas),
        )
}

fn legend_dot(label: &str, color: Color, theme: &ClustivoTheme) -> El {
    row()
        .gap(4.0)
        .center_y()
        .shrink_by(0.0)
        .child(el().size(7.0, 7.0).radius(3.5).fill(color).a11y_hidden())
        .child(
            text(label)
                .font(theme.ty_overline)
                .color(theme.kit.c.text_muted),
        )
}

fn sample_dag_curve(p0: [f32; 2], p1: [f32; 2], same_lane: bool) -> Vec<[f32; 2]> {
    let steps = 16usize;
    let mut out = Vec::with_capacity(steps + 1);
    let (c1, c2) = if same_lane {
        let bow = 42.0;
        ([p0[0] + bow, p0[1]], [p1[0] + bow, p1[1]])
    } else {
        let dx = ((p1[0] - p0[0]).abs() * 0.48).max(32.0);
        ([p0[0] + dx, p0[1]], [p1[0] - dx, p1[1]])
    };
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let x = u * u * u * p0[0]
            + 3.0 * u * u * t * c1[0]
            + 3.0 * u * t * t * c2[0]
            + t * t * t * p1[0];
        let y = u * u * u * p0[1]
            + 3.0 * u * u * t * c1[1]
            + 3.0 * u * t * t * c2[1]
            + t * t * t * p1[1];
        out.push([x, y]);
    }
    out
}

fn compute_connected_lineage(lineage: &FluxLineageGraph, anchor: &str) -> BTreeSet<String> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(lineage.nodes.len());
    for e in &lineage.edges {
        adj.entry(e.from_id.as_str())
            .or_default()
            .push(e.to_id.as_str());
        adj.entry(e.to_id.as_str())
            .or_default()
            .push(e.from_id.as_str());
    }
    let mut set: BTreeSet<&str> = BTreeSet::new();
    set.insert(anchor);
    let mut q: VecDeque<&str> = VecDeque::new();
    q.push_back(anchor);
    while let Some(cur) = q.pop_front() {
        if let Some(neighbors) = adj.get(cur) {
            for &next in neighbors {
                if set.insert(next) {
                    q.push_back(next);
                }
            }
        }
    }
    set.into_iter().map(str::to_owned).collect()
}

fn dag_node_colors(node: &FluxLineageNode, theme: &ClustivoTheme) -> StateColors {
    if node.suspended {
        return theme.k8s.pending;
    }
    match node.health {
        HealthLevel::Healthy => theme.k8s.running,
        HealthLevel::Error => theme.k8s.failed,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending,
        HealthLevel::Unknown => theme.k8s.neutral,
    }
}

fn short_flux_kind(kind: &str) -> String {
    match kind {
        "GitRepository" => "GitRepo".to_owned(),
        "HelmRepository" => "HelmRepo".to_owned(),
        "OCIRepository" => "OCIRepo".to_owned(),
        "Kustomization" => "Kust".to_owned(),
        "HelmRelease" => "HelmRel".to_owned(),
        "ResourceSet" => "ResSet".to_owned(),
        "Deployment" => "Deploy".to_owned(),
        "StatefulSet" => "Sts".to_owned(),
        "DaemonSet" => "Ds".to_owned(),
        "Service" => "Svc".to_owned(),
        other => other.to_owned(),
    }
}

fn sanitize_dag_key(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use clustivo_types::{ClusterId, FluxLineageEdge};

    use super::*;

    fn mk_node(id: &str, kind: &str, tier: FluxLineageTier) -> FluxLineageNode {
        FluxLineageNode {
            id: id.to_owned(),
            key: ObjectKey {
                cluster_id: ClusterId::from("c1"),
                kind: ResourceKindRef::pod(),
                namespace: Some("ns".to_owned()),
                name: id.to_owned(),
                uid: ResourceUid::from(id),
            },
            kind: kind.to_owned(),
            namespace: "ns".to_owned(),
            name: id.to_owned(),
            detail: String::new(),
            status: "Ready".to_owned(),
            health: HealthLevel::Healthy,
            suspended: false,
            tier,
            downstream_impacted: false,
        }
    }

    #[test]
    fn computes_four_tier_dag_layout_left_to_right() {
        let g = FluxLineageGraph {
            nodes: vec![
                mk_node("src", "GitRepository", FluxLineageTier::Source),
                mk_node("ks", "Kustomization", FluxLineageTier::Reconciler),
                mk_node("dep", "Deployment", FluxLineageTier::Workload),
                mk_node("pod", "Pod", FluxLineageTier::Pod),
            ],
            edges: vec![
                FluxLineageEdge {
                    from_id: "src".to_owned(),
                    to_id: "ks".to_owned(),
                    relation: "source".to_owned(),
                },
                FluxLineageEdge {
                    from_id: "ks".to_owned(),
                    to_id: "dep".to_owned(),
                    relation: "manages".to_owned(),
                },
                FluxLineageEdge {
                    from_id: "dep".to_owned(),
                    to_id: "pod".to_owned(),
                    relation: "owns".to_owned(),
                },
            ],
        };
        let layout = compute_flux_dag_layout(&g);
        assert_eq!(layout.lanes.len(), 4);
        assert_eq!(layout.nodes.len(), 4);
        assert!(layout.lanes[0].x < layout.lanes[1].x);
        assert!(layout.lanes[1].x < layout.lanes[2].x);
        assert!(layout.lanes[2].x < layout.lanes[3].x);
    }

    #[test]
    fn event_filter_supports_exclusion_wildcards_and_warnings() {
        let ev_ok = FluxEventRow {
            timestamp_epoch_ms: 1000,
            event_type: "Normal".to_owned(),
            reason: "ReconciliationSucceeded".to_owned(),
            involved_kind: "Kustomization".to_owned(),
            involved_name: "infra".to_owned(),
            involved_namespace: Some("flux-system".to_owned()),
            message: "Applied revision main@abc".to_owned(),
            count: 1,
            actor: None,
        };
        let ev_fail = FluxEventRow {
            timestamp_epoch_ms: 2000,
            event_type: "Warning".to_owned(),
            reason: "HealthCheckFailed".to_owned(),
            involved_kind: "Kustomization".to_owned(),
            involved_name: "apps".to_owned(),
            involved_namespace: Some("payments".to_owned()),
            message: "Deployment billing-worker failed".to_owned(),
            count: 3,
            actor: None,
        };

        assert!(!flux_event_matches_filter(
            &ev_ok,
            "!ReconciliationSucceeded",
            false,
            None
        ));
        assert!(flux_event_matches_filter(
            &ev_fail,
            "!ReconciliationSucceeded",
            false,
            None
        ));
        assert!(flux_event_matches_filter(
            &ev_fail,
            "bill* -infra",
            true,
            Some("Kustomization")
        ));
        assert!(!flux_event_matches_filter(&ev_ok, "", true, None));
    }

    #[test]
    fn search_and_status_filter_matches_expected_states() {
        assert!(flux_item_matches_search_and_status(
            "apps",
            "payments",
            "main@abc",
            Some("HealthCheckFailed"),
            "OutOfSync",
            HealthLevel::Error,
            false,
            false,
            "pay* !redis",
            FluxStatusFilter::Failing,
        ));
        assert!(!flux_item_matches_search_and_status(
            "apps",
            "payments",
            "main@abc",
            Some("HealthCheckFailed"),
            "OutOfSync",
            HealthLevel::Error,
            false,
            false,
            "!apps",
            FluxStatusFilter::All,
        ));
        assert!(flux_item_matches_search_and_status(
            "redis",
            "payments",
            "19.5.0",
            None,
            "Synced",
            HealthLevel::Healthy,
            false,
            true,
            "",
            FluxStatusFilter::Favorites,
        ));
    }
}
