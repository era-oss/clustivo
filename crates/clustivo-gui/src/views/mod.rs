//! Workspace views and shared [`ViewRenderCtx`] contract for Track E & Track F views.
//!
//! Track F (`gui-views`) can upgrade `pulse`, `topology`, `xray`, `logs`, `terminal`,
//! `port_forward`, `helm`, `sanitizer`, `capacity`, `rbac`, `reachability`, and `timeline`
//! independently against [`ViewRenderCtx`] without modifying `shell.rs` or `state.rs`.

pub mod ai_panel;
pub mod argocd;
pub mod attack_paths;
pub mod auth_health;
pub mod autoscaling;
pub mod capacity;
pub mod catalog;
pub mod cnpg;
pub mod compare;
pub mod compliance;
pub mod crossplane;
pub mod device_resources;
pub mod dns_probe;
pub mod error_logs;
pub mod external_secrets;
pub mod federation;
pub mod fleet;
pub mod flux_dag;
pub mod fluxcd;
pub mod gitops_pr;
pub mod heatmap;
pub mod helm;
pub mod images;
pub mod inspector;
pub mod kueue;
pub mod local_clusters;
pub mod logs;
pub mod openeverest;
pub mod orphans;
pub mod palette;
pub mod pipelines;
pub mod policy_reports;
pub mod port_forward;
pub mod promql;
pub mod pulse;
pub mod pvc_disk;
pub mod rbac;
pub mod rca;
pub mod reachability;
pub mod runtime_security;
pub mod sanitizer;
pub mod security;
pub mod settings;
pub mod table;
pub mod team_sync;
pub mod templates_preview;
pub mod terminal;
pub mod timeline;
pub mod topology;
pub mod traces;
pub mod updates;
pub mod upgrade;
pub mod what_if;
pub mod xray;

use clustivo_i18n::{format_age, tr};
use clustivo_types::{HealthLevel, Language, ObjectKey};
use rune::{Color, El, Icon, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, StateColors};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, GuiState, InspectorTab, now_epoch_ms};
use crate::theme::ClustivoTheme;

/// Immutable render context passed into every workspace, inspector, and dock view.
pub struct ViewRenderCtx<'a, S: GuiHost> {
    pub host: &'a S,
    pub gui: &'a GuiState,
    pub theme: &'a ClustivoTheme,
    pub lang: Language,
    pub reduced_motion: bool,
    pub now_ms: i64,
    pub topology_pane_size: [f32; 2],
    pub inspector_width: f32,
    pub dispatch: fn(&mut S, &mut Tx, GuiAction),
}

impl<'a, S: GuiHost> ViewRenderCtx<'a, S> {
    #[must_use]
    pub fn new(
        host: &'a S,
        theme: &'a ClustivoTheme,
        reduced_motion: bool,
        topology_pane_size: [f32; 2],
        inspector_width: f32,
        dispatch: fn(&mut S, &mut Tx, GuiAction),
    ) -> Self {
        let gui = host.gui();
        Self {
            host,
            gui,
            theme,
            lang: gui.config.language,
            reduced_motion,
            now_ms: gui.reference_now_ms.unwrap_or_else(now_epoch_ms),
            topology_pane_size,
            inspector_width,
            dispatch,
        }
    }
}

/// Routes any [`ActiveView`] cleanly to its owning module (shared by primary & split panes).
pub fn render_view_by_kind<S: GuiHost>(
    view: ActiveView,
    ctx: &ViewRenderCtx<'_, S>,
    layer: &mut Vec<El>,
) -> El {
    match view {
        ActiveView::Catalog => catalog::render(ctx, layer),
        ActiveView::Fleet => fleet::render(ctx, layer),
        ActiveView::Pulse => pulse::render(ctx, layer),
        ActiveView::Workloads => table::render(ctx, layer),
        ActiveView::Topology => topology::render(ctx, layer),
        ActiveView::NodeTopology => topology::render_node_topology(ctx, layer),
        ActiveView::Heatmap => heatmap::render(ctx, layer),
        ActiveView::XRay => xray::render(ctx, layer),
        ActiveView::Helm => helm::render(ctx, layer),
        ActiveView::PromQl => promql::render(ctx, layer),
        ActiveView::Sanitizer => sanitizer::render(ctx, layer),
        ActiveView::Upgrade => upgrade::render(ctx, layer),
        ActiveView::Security => security::render(ctx, layer),
        ActiveView::Images => images::render(ctx, layer),
        ActiveView::Compliance => compliance::render(ctx, layer),
        ActiveView::Capacity => capacity::render(ctx, layer),
        ActiveView::Rbac => rbac::render(ctx, layer),
        ActiveView::Reachability => reachability::render(ctx, layer),
        ActiveView::Timeline => timeline::render(ctx, layer),
        ActiveView::Orphans => orphans::render(ctx, layer),
        ActiveView::PolicyReports => policy_reports::render(ctx, layer),
        ActiveView::AttackPaths => attack_paths::render(ctx, layer),
        ActiveView::PvcDisk => pvc_disk::render(ctx, layer),
        ActiveView::Pipelines => pipelines::render(ctx, layer),
        ActiveView::RuntimeSecurity => runtime_security::render(ctx, layer),
        ActiveView::Federation => federation::render(ctx, layer),
        ActiveView::GitOpsPr => gitops_pr::render(ctx, layer),
        ActiveView::TemplatesPreview => templates_preview::render(ctx, layer),
        ActiveView::TeamSync => team_sync::render(ctx, layer),
        ActiveView::LocalClusters => local_clusters::render(ctx, layer),
        ActiveView::AiPanel => ai_panel::render(ctx, layer),
        ActiveView::ErrorLogs => error_logs::render(ctx, layer),
        ActiveView::Updates => updates::render(ctx),
        ActiveView::Settings => settings::render(ctx, layer),
        ActiveView::AutoScaling => autoscaling::render(ctx, layer),
        ActiveView::DeviceResources => device_resources::render(ctx, layer),
        ActiveView::ArgoCd => argocd::render(ctx, layer),
        ActiveView::FluxCd => fluxcd::render(ctx, layer),
        ActiveView::ExternalSecrets => external_secrets::render(ctx, layer),
        ActiveView::Cnpg => cnpg::render(ctx, layer),
        ActiveView::OpenEverest => openeverest::render(ctx, layer),
        ActiveView::Crossplane => crossplane::render(ctx, layer),
        ActiveView::WhatIf => what_if::render(ctx, layer),
        ActiveView::Traces => traces::render(ctx, layer),
        ActiveView::DnsProbe => dns_probe::render(ctx, layer),
        ActiveView::AuthHealth => auth_health::render(ctx, layer),
        ActiveView::Compare => compare::render(ctx, layer),
        ActiveView::Rca => rca::render(ctx, layer),
        ActiveView::Kueue => kueue::render(ctx, layer),
    }
}

/// Routes the active main-pane view cleanly to its owning module.
pub fn render_active_view<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    render_view_by_kind(ctx.gui.active_view, ctx, layer)
}

/// Compact semantic pill badge honoring narrow-pane truncation rules.
pub fn status_pill(label: &str, colors: StateColors, theme: &ClustivoTheme) -> El {
    row()
        .shrink_by(0.0)
        .center_y()
        .gap(5.0)
        .px(7.0)
        .py(2.0)
        .radius(999.0)
        .fill(colors.bg)
        .border(1.0, colors.border)
        .child(
            el().size(6.0, 6.0)
                .radius(3.0)
                .fill(colors.fg)
                .a11y_hidden(),
        )
        .child(text(label).font(theme.kit.ty.small_medium).color(colors.fg))
}

/// Neutral pill chip for labels, hidden-column filter matches, and tags.
pub fn chip_pill(label: &str, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    row()
        .shrink()
        .min_w(0.0)
        .center_y()
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            text(label)
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

/// Clickable cross-view resource jump chip (`U-01`) opening the Inspector on `tab`.
pub fn resource_jump_chip<S: GuiHost>(
    label: &str,
    key: ObjectKey,
    tab: InspectorTab,
    element_key: impl Into<String>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::OpenInspector {
                    key: key.clone(),
                    tab,
                },
            );
        })
        .build(&ctx.theme.kit)
        .key(element_key.into())
}

/// Compact 1-click button jumping to the resource's Ego Map in Inspector (`U-01`).
pub fn resource_ego_map_button<S: GuiHost>(
    key: ObjectKey,
    element_key: impl Into<String>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let dispatch = ctx.dispatch;
    Button::new(tr(ctx.lang, "inspector.ego_map"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::OpenInspector {
                    key: key.clone(),
                    tab: InspectorTab::EgoMap,
                },
            );
        })
        .build(&ctx.theme.kit)
        .key(element_key.into())
}

/// Elevated card surface with theme-aware border and shadow.
pub fn card_shell(theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let mut e = col()
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(8.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak);
    if !theme.card_shadow.is_empty() {
        e = k.elevate(e, &theme.card_shadow);
    }
    e
}

/// Horizontal hairline divider.
pub fn h_divider(color: Color) -> El {
    el().w_full().h(1.0).fill(color).a11y_hidden()
}

/// Standard two-column key/value metadata row.
pub fn kv_row(label: &str, value: &str, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .center_y()
        .py(3.0)
        .child(
            text(label)
                .w(116.0)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(value)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .selectable(true)
                .wrap()
                .grow(1.0)
                .min_w(0.0),
        )
}

/// Consistent empty-state banner inside workspace views.
pub fn empty_state(title: &str, detail: &str, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .center()
        .padding(24.0)
        .gap(6.0)
        .child(
            text(title)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(detail)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

/// Section heading bar with right-aligned optional trailing element.
pub fn view_header(title: &str, subtitle: &str, trailing: Option<El>, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let mut r = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title)
                        .font(theme.ty_page_title)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(subtitle)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        )
        .child(spacer());
    if let Some(t) = trailing {
        r = r.child(t);
    }
    r
}

/// Formats resource age using `clustivo-i18n::format_age`.
#[must_use]
pub fn format_record_age(lang: Language, created_ms: i64, now_ms: i64) -> String {
    if created_ms <= 0 {
        "—".to_owned()
    } else {
        format_age(lang, created_ms, now_ms.max(created_ms))
    }
}

/// Formats semantic dot color for a [`HealthLevel`].
#[must_use]
pub fn health_dot_color(health: HealthLevel, theme: &ClustivoTheme) -> Color {
    match health {
        HealthLevel::Healthy => theme.k8s.running.fg,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending.fg,
        HealthLevel::Error => theme.k8s.failed.fg,
        HealthLevel::Unknown => theme.k8s.neutral.fg,
    }
}

static SCORE_RING_TRACK: Icon = Icon {
    name: "clustivo-score-ring-track",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="2" fill="none"/>"#,
};

/// Returns a cached SVG arc icon quantized to 2% steps (at most 51 static entries).
fn score_arc_icon(value: f32) -> &'static Icon {
    use std::sync::Mutex;
    static CACHE: Mutex<[Option<&'static Icon>; 51]> = Mutex::new([None; 51]);
    let step = (value.clamp(0.0, 1.0) * 50.0).round() as usize;
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = cache[step] {
        return existing;
    }
    let angle = (step as f32 / 50.0) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
    let (x, y) = (8.0 + 6.0 * angle.cos(), 8.0 + 6.0 * angle.sin());
    let large_arc = usize::from(step > 25);
    let body: &'static str = if step == 0 {
        ""
    } else if step == 50 {
        r#"<circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="2" fill="none"/>"#
    } else {
        Box::leak(
            format!(
                r#"<path d="M8 2A6 6 0 {large_arc} 1 {x:.3} {y:.3}" stroke="currentColor" stroke-width="2" stroke-linecap="round" fill="none"/>"#
            )
            .into_boxed_str(),
        )
    };
    let created: &'static Icon = Box::leak(Box::new(Icon {
        name: "clustivo-score-ring-arc",
        view: 16.0,
        body,
    }));
    cache[step] = Some(created);
    created
}

/// Renders a circular donut score gauge whose arc uses the caller's semantic `color`.
#[must_use]
pub fn score_ring(value: f32, size: f32, color: Color, track_color: Color, label: &str) -> El {
    let clamped = value.clamp(0.0, 1.0);
    el().role("progressbar")
        .label(label.to_owned())
        .size(size, size)
        .shrink_by(0.0)
        .child(
            icon(&SCORE_RING_TRACK, size)
                .absolute(0.0, 0.0)
                .color(track_color)
                .opacity(0.22),
        )
        .child(
            icon(score_arc_icon(clamped), size)
                .absolute(0.0, 0.0)
                .color(color),
        )
}
