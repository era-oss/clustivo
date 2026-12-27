//! Resilient Port-Forward Manager Dock view (`:pf`, `F-09.1` – `F-09.3`):
//! - Real OS browser `Open` (`open_external_url`) + real OS clipboard `Copy` (`copy_to_clipboard`)
//! - Save Preset (`SavePortForwardPreset`) & SQLite Saved Presets quick-launch strip
//! - Built-in `hey`-style HTTP Burst Benchmark (`Ctrl+Shift+B`, `RunHttpBenchmark`) displaying RPS,
//!   status code distribution, and p50/p95/p99 latency results!

use std::cell::Cell;

use clustivo_i18n::{MsgKey, format_bytes, tr, tr_fmt, tr_key};
use clustivo_types::{
    HealthLevel, HttpDiagnosticBenchResult, PortForwardId, PortForwardSpec, PortForwardState,
    PortForwardTarget,
};
use rune::{El, Icon, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{BarChart, Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::icon_btn::{IconChromeButton, IconChromeVariant};
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::empty_state_with_action;
use crate::host::GuiHost;
use crate::state::{GuiAction, RbacPerm};
use crate::theme::{chrome, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

thread_local! {
    static PF_BENCH_TABLE_VIEW: Cell<bool> = const { Cell::new(false) };
}

static ICON_PF_LINK: Icon = Icon {
    name: "clustivo-pf-link",
    view: 16.0,
    body: r#"<path d="M6.4 9.6L9.6 6.4M5.4 11.4L4.2 12.6A2.2 2.2 0 0 1 1.1 9.5L2.9 7.7A2.2 2.2 0 0 1 6 7.7M10.6 4.6L11.8 3.4A2.2 2.2 0 0 1 14.9 6.5L13.1 8.3A2.2 2.2 0 0 1 10 8.3" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" fill="none"/>"#,
};
static ICON_PF_PLAY: Icon = Icon {
    name: "clustivo-pf-play",
    view: 16.0,
    body: r#"<path d="M4.8 3.2L12.6 8L4.8 12.8V3.2Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round" fill="currentColor"/>"#,
};
static ICON_PF_REMOVE: Icon = Icon {
    name: "clustivo-pf-remove",
    view: 16.0,
    body: r#"<path d="M4.2 4.2L11.8 11.8M11.8 4.2L4.2 11.8" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" fill="none"/>"#,
};
static ICON_PF_OPEN_EXT: Icon = Icon {
    name: "clustivo-pf-open-ext",
    view: 16.0,
    body: r#"<path d="M9.4 2.8H13.2V6.6M13.2 2.8L7.2 8.8M12.2 9.4V12.2A1.4 1.4 0 0 1 10.8 13.6H3.8A1.4 1.4 0 0 1 2.4 12.2V5.2A1.4 1.4 0 0 1 3.8 3.8H6.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_PF_COPY: Icon = Icon {
    name: "clustivo-pf-copy",
    view: 16.0,
    body: r#"<rect x="5.4" y="5.4" width="8.2" height="8.2" rx="1.4" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M10.4 5.4V3.8A1.4 1.4 0 0 0 9 2.4H3.8A1.4 1.4 0 0 0 2.4 3.8V9A1.4 1.4 0 0 0 3.8 10.4H5.4" stroke="currentColor" stroke-width="1.35" fill="none"/>"#,
};
static ICON_PF_RESTART: Icon = Icon {
    name: "clustivo-pf-restart",
    view: 16.0,
    body: r#"<path d="M13 8A5 5 0 1 1 11.4 4.3M13 2.8V5.6H10.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_PF_STOP: Icon = Icon {
    name: "clustivo-pf-stop",
    view: 16.0,
    body: r#"<rect x="4" y="4" width="8" height="8" rx="1.4" stroke="currentColor" stroke-width="1.35" fill="currentColor"/>"#,
};
static ICON_PF_CHECK_OFF: Icon = Icon {
    name: "clustivo-pf-check-off",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="11.6" height="11.6" rx="2.4" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
};
static ICON_PF_CHECK_ON: Icon = Icon {
    name: "clustivo-pf-check-on",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="11.6" height="11.6" rx="2.4" stroke="currentColor" stroke-width="1.5" fill="none"/><path d="M4.8 8.2L7 10.4L11.2 5.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Formats a local port-forward HTTP URL, bracketing IPv6 literal hosts (`[::1]`).
#[must_use]
pub fn format_port_forward_url(local_host: &str, local_port: u16) -> String {
    let host = local_host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("http://[{host}]:{local_port}")
    } else {
        format!("http://{host}:{local_port}")
    }
}

/// Formats `(primary_direct_url, alias_url)` for a tunnel (`BUG-P2-04`):
/// - `primary` is ALWAYS the directly reachable loopback URL (`http://127.0.0.1:<port>` or
///   `http://[::1]:<port>`) so `Open in Browser` never hits `NXDOMAIN`.
/// - When `friendly_alias` is configured, single-label aliases normalize to `<alias>.localhost`
///   (RFC 6761) and are returned in the secondary slot; otherwise both slots return `direct`.
#[must_use]
pub fn format_port_forward_urls(
    local_host: &str,
    local_port: u16,
    friendly_alias: Option<&str>,
) -> (String, String) {
    let direct = format_port_forward_url(local_host, local_port);
    let alias = friendly_alias
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|raw| {
            let normalized = if raw.contains('.')
                || raw.contains(':')
                || raw.eq_ignore_ascii_case("localhost")
            {
                raw.to_owned()
            } else {
                format!("{raw}.localhost")
            };
            format_port_forward_url(&normalized, local_port)
        })
        .unwrap_or_else(|| direct.clone());
    (direct, alias)
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Inline Quick Create Port-Forward bar
    let target_input = TextInput::new(&gui.widgets.pf_target_edit)
        .placeholder("ns/service-or-pod")
        .label(tr(lang, "pf.target_resource_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_target_edit)
        .build(k)
        .w(165.0);
    let remote_input = TextInput::new(&gui.widgets.pf_remote_port_edit)
        .placeholder("8080")
        .label(tr(lang, "pf.remote_port_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_remote_port_edit)
        .build(k)
        .w(68.0);
    let local_input = TextInput::new(&gui.widgets.pf_local_port_edit)
        .placeholder(tr(lang, "pf.local_port_placeholder"))
        .label(tr(lang, "pf.local_port_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_local_port_edit)
        .build(k)
        .w(68.0);

    let pf_gate = gui.action_gate_reason(gui.active_cluster.as_ref(), RbacPerm::PortForward, false);
    let ipv6_bind = gui.view_states.port_forward.ipv6_bind;
    let stopped_or_err_count = gui
        .port_forwards
        .values()
        .filter(|st| {
            matches!(
                st.state,
                PortForwardState::Stopped | PortForwardState::Error(_)
            )
        })
        .count();
    let active_count = gui.port_forwards.len().saturating_sub(stopped_or_err_count);

    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .px(spacing::LG)
        .py(spacing::SM)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(lang, "nav.port_forwards"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(ds_status_pill(
            &tr_fmt(
                lang,
                "pf.active_count",
                &[("count", &active_count.to_string())],
            ),
            if active_count > 0 {
                StatusGlyph::CircleFilled
            } else {
                StatusGlyph::CircleDashed
            },
            if active_count > 0 {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(spacer());

    if stopped_or_err_count > 0 {
        header_row = header_row.child(
            Button::new(tr(lang, "pf.clear_stopped"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearStoppedPortForwards);
                })
                .build(k)
                .key("pf-clear-stopped-btn"),
        );
    }

    let builder_row = row()
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(5.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(
            Button::new(if gui.pf_draft_is_service {
                "Service"
            } else {
                "Pod"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::TogglePfTargetKind);
            })
            .build(k),
        )
        .child(target_input)
        .child(text(":").font(theme.ty_mono_num).color(k.c.text_muted))
        .child(remote_input)
        .child(
            text("→")
                .font(theme.ty_mono_num)
                .color(k.c.text_faint)
                .shrink_by(0.0),
        )
        .child(
            Button::new(if ipv6_bind { "[::1]" } else { "127.0.0.1" })
                .variant(if ipv6_bind {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    let st = &mut s.gui_mut().view_states.port_forward;
                    st.ipv6_bind = !st.ipv6_bind;
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .label(tr(lang, "pf.ipv6_on"))
                .key("pf-ipv6-bind-toggle"),
        )
        .child(text(":").font(theme.ty_mono_num).color(k.c.text_muted))
        .child(local_input)
        .child(spacer())
        .child(
            Button::new(format!("+ {}", tr(lang, "action.port_forward")))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(pf_gate.is_some())
                .help(pf_gate.unwrap_or(tr(lang, "action.port_forward")))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if s.gui().view_states.port_forward.ipv6_bind {
                        let raw_target = s.gui().widgets.pf_target_edit.text.trim().to_owned();
                        if !raw_target.is_empty()
                            && let Some(cid) = s.gui().active_cluster.clone()
                        {
                            let (ns, name) = if let Some((n, rest)) = raw_target.split_once('/') {
                                (n.to_owned(), rest.to_owned())
                            } else {
                                (
                                    s.gui()
                                        .selected_single_namespace()
                                        .unwrap_or_else(|| "default".to_owned()),
                                    raw_target,
                                )
                            };
                            let remote_port = s
                                .gui()
                                .widgets
                                .pf_remote_port_edit
                                .text
                                .trim()
                                .parse::<u16>()
                                .unwrap_or(0);
                            let local_port = s
                                .gui()
                                .widgets
                                .pf_local_port_edit
                                .text
                                .trim()
                                .parse::<u16>()
                                .unwrap_or(0);
                            let id =
                                PortForwardId::new(format!("pf:{cid}:{ns}:{name}:{remote_port}"));
                            let target = if s.gui().pf_draft_is_service {
                                PortForwardTarget::Service {
                                    name,
                                    service_port: remote_port,
                                }
                            } else {
                                PortForwardTarget::Pod { name, remote_port }
                            };
                            s.gui_mut().widgets.pf_target_edit = rune::TextEdit::new("");
                            let spec = PortForwardSpec {
                                id,
                                cluster_id: cid,
                                namespace: ns,
                                target,
                                local_host: "::1".to_owned(),
                                local_port,
                                friendly_alias: None,
                                auto_reconnect: true,
                                allow_non_loopback: false,
                            };
                            dispatch(s, tx, GuiAction::LaunchSavedPortForward(spec));
                            return;
                        }
                    }
                    dispatch(s, tx, GuiAction::StartQuickPortForward);
                })
                .build(k),
        );

    let quick_bar = col()
        .w_full()
        .min_w(0.0)
        .child(header_row)
        .child(h_divider(k.c.border_muted))
        .child(builder_row);

    // Saved SQLite Port-Forward Presets strip
    let presets_bar = if gui.saved_port_forwards.is_empty() {
        None
    } else {
        let mut bar = row()
            .key("pf-saved-presets-bar")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(4.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.bg_deep)
            .child(
                text(tr(lang, "pf.saved_presets_label"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );
        for spec in &gui.saved_port_forwards {
            let label = spec
                .friendly_alias
                .clone()
                .unwrap_or_else(|| format!("{}:{}", spec.namespace, spec.local_port));
            let spec_click = spec.clone();
            let del_id = spec.id.clone();
            bar = bar.child(
                row()
                    .gap(2.0)
                    .center_y()
                    .child(
                        IconChromeButton::new(
                            format!("pf-preset-launch-{}", spec.id.0),
                            &ICON_PF_PLAY,
                            tr_fmt(lang, "pf.launch_preset_a11y", &[("label", &label)]),
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .variant(IconChromeVariant::Outline)
                        .build(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::LaunchSavedPortForward(spec_click.clone()));
                        }),
                    )
                    .child(
                        text(label.clone())
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        IconChromeButton::new(
                            format!("pf-preset-delete-{}", spec.id.0),
                            &ICON_PF_REMOVE,
                            tr_fmt(lang, "pf.delete_preset_a11y", &[("label", &label)]),
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .variant(IconChromeVariant::Ghost)
                        .build(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DeletePortForwardPreset(del_id.clone()));
                        }),
                    ),
            );
        }
        Some(bar)
    };

    let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);

    // HTTP Burst Benchmark Results Card (`F-09.3`) with accessible `Chart | Table` view
    let bench_table_view = PF_BENCH_TABLE_VIEW.with(Cell::get);
    if let Some(bench) = &gui.last_benchmark {
        let mut status_summary = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for (code, count) in &bench.status_counts {
            status_summary = status_summary.child(chip_pill(
                &tr_fmt(
                    lang,
                    "pf.http_status_chip",
                    &[("code", &code.to_string()), ("count", &count.to_string())],
                ),
                theme,
            ));
        }
        let mut bench_card = card_shell(theme)
            .key("pf-benchmark-result-card")
            .gap(spacing::MD)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::MD)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(format!("{} — {}", tr(lang, "benchmark.title"), bench.url))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(ds_status_pill(
                        &format!(
                            "{:.1} {}",
                            bench.requests_per_sec,
                            tr(lang, "benchmark.rps")
                        ),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "pf.bench_percentiles",
                            &[
                                ("p50", &format!("{:.1}", bench.p50_ms)),
                                ("p95", &format!("{:.1}", bench.p95_ms)),
                                ("p99", &format!("{:.1}", bench.p99_ms)),
                            ],
                        ),
                        theme,
                    ))
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "pf.bench_ok_ratio",
                            &[
                                ("ok", &bench.succeeded.to_string()),
                                ("total", &bench.total_requests.to_string()),
                                ("ms", &bench.duration_ms.to_string()),
                            ],
                        ),
                        theme,
                    ))
                    .child(
                        row()
                            .shrink_by(0.0)
                            .gap(2.0)
                            .padding(2.0)
                            .radius(radius::MD)
                            .fill(k.c.bg_deep)
                            .border(1.0, k.c.border_muted)
                            .center_y()
                            .child(
                                Button::new(tr(lang, "pf.chart_btn"))
                                    .variant(if !bench_table_view {
                                        ButtonVariant::Submit
                                    } else {
                                        ButtonVariant::Ghost
                                    })
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                                        PF_BENCH_TABLE_VIEW.with(|c| c.set(false));
                                        s.gui_mut().bump_revision();
                                    })
                                    .build(k)
                                    .key("pf-bench-chart-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "catalog.view_table"))
                                    .variant(if bench_table_view {
                                        ButtonVariant::Submit
                                    } else {
                                        ButtonVariant::Ghost
                                    })
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                                        PF_BENCH_TABLE_VIEW.with(|c| c.set(true));
                                        s.gui_mut().bump_revision();
                                    })
                                    .build(k)
                                    .key("pf-bench-table-btn"),
                            ),
                    ),
            )
            .child(status_summary);
        if !bench.histogram_buckets.is_empty() {
            if bench_table_view {
                let total_hist: u64 = bench
                    .histogram_buckets
                    .iter()
                    .map(|(_, c)| *c as u64)
                    .sum::<u64>()
                    .max(1);
                let mut tbl = col()
                    .key("pf-benchmark-histogram-table")
                    .role("table")
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::XS)
                    .padding(spacing::MD)
                    .radius(radius::MD)
                    .fill(k.c.bg_base)
                    .border(1.0, k.c.border_muted)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(spacing::MD)
                            .child(
                                text(tr(lang, "pf.col_latency_bucket"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(
                                text(tr(lang, "pf.col_count"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .shrink_by(0.0),
                            )
                            .child(
                                text(tr(lang, "pf.col_share"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .shrink_by(0.0),
                            ),
                    )
                    .child(h_divider(k.c.border_muted));
                for (bucket_label, count) in &bench.histogram_buckets {
                    let pct = (*count as f64 / total_hist as f64) * 100.0;
                    tbl = tbl.child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .min_h(chrome::TABLE_ROW_H_DENSE)
                            .gap(spacing::MD)
                            .center_y()
                            .child(
                                text(bucket_label.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(chip_pill(&count.to_string(), theme))
                            .child(
                                text(format!("{pct:.1}%"))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .shrink_by(0.0),
                            ),
                    );
                }
                bench_card = bench_card.child(tbl);
            } else {
                let mut hist = BarChart::new("pf-benchmark-histogram")
                    .label(tr(lang, "pf.histogram_label"))
                    .height(110.0)
                    .color(k.c.text_accent)
                    .format(|v| format!("{v:.0}"));
                for (bucket_label, count) in &bench.histogram_buckets {
                    hist = hist.bar(bucket_label.clone(), *count as f32);
                }
                bench_card = bench_card.child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .padding(spacing::SM)
                        .radius(radius::MD)
                        .fill(k.c.bg_base)
                        .border(1.0, k.c.border_muted)
                        .child(hist.build(k)),
                );
            }
        }
        list = list.child(bench_card);
    }

    // P1-3: Loopback HTTP/TLS Diagnostic Bench Error / Results Card
    if let Some(err_msg) = &gui.http_diag_error {
        list = list.child(
            row()
                .key("pf-http-diag-error")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(theme.k8s.failed.bg)
                .border(1.0, theme.k8s.failed.border)
                .child(ds_status_pill(
                    tr_key(lang, MsgKey::BenchDiagnosticTab),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                    theme,
                ))
                .child(
                    text(err_msg.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }
    if let Some(diag) = gui.http_diag_result.as_ref().filter(|d| {
        gui.port_forwards
            .get(&d.base.port_forward_id)
            .is_some_and(|st| {
                gui.active_cluster
                    .as_ref()
                    .is_some_and(|cid| &st.spec.cluster_id == cid)
            })
    }) {
        list = list.child(render_diagnostic_bench_card(diag, ctx));
    }

    if gui.port_forwards.is_empty() {
        list = list.child(empty_state_with_action(
            Some(&ICON_PF_LINK),
            tr(lang, "pf.empty_title"),
            tr(lang, "pf.empty_detail"),
            None::<&str>,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        ));
    } else {
        // Inline Benchmark target parameters bar
        let bench_path = TextInput::new(&gui.widgets.bench_path_edit)
            .placeholder("/healthz")
            .label(tr(lang, "pf.benchmark_path_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.bench_path_edit)
            .build(k)
            .w(110.0);
        let bench_reqs = TextInput::new(&gui.widgets.bench_requests_edit)
            .placeholder("100")
            .label(tr(lang, "benchmark.requests"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.bench_requests_edit)
            .build(k)
            .w(58.0);
        let bench_conc = TextInput::new(&gui.widgets.bench_concurrency_edit)
            .placeholder("10")
            .label(tr(lang, "benchmark.concurrency"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.bench_concurrency_edit)
            .build(k)
            .w(50.0);

        list = list.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "pf.benchmark_bar_label"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        )
                        .child(bench_path)
                        .child(text("N:").font(k.ty.small).color(k.c.text_muted))
                        .child(bench_reqs)
                        .child(text("C:").font(k.ty.small).color(k.c.text_muted))
                        .child(bench_conc),
                )
                .child(
                    row()
                        .key("pf-http-diag-controls")
                        .w_full()
                        .min_w(0.0)
                        .px(8.0)
                        .py(5.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .radius(radius::MD)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_muted)
                        .child(chip_pill(tr_key(lang, MsgKey::BenchDiagnosticTab), theme))
                        .child(
                            Button::new(tr_key(lang, MsgKey::BenchUseTls))
                                .variant(if gui.http_diag_use_tls {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Outline
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleHttpDiagTls);
                                })
                                .build(k)
                                .key("pf-diag-use-tls-btn"),
                        )
                        .child(
                            TextInput::new(&gui.http_diag_sni_edit)
                                .placeholder(tr_key(lang, MsgKey::BenchSniOverride))
                                .label(tr_key(lang, MsgKey::BenchSniOverride))
                                .on_edit(|s: &mut S| &mut s.gui_mut().http_diag_sni_edit)
                                .on_change(move |s: &mut S, tx: &mut Tx| {
                                    let sni = s.gui().http_diag_sni_edit.text.clone();
                                    dispatch(s, tx, GuiAction::SetHttpDiagSni(sni));
                                })
                                .build(k)
                                .key("pf-diag-sni-input")
                                .w(140.0),
                        )
                        .child(
                            row()
                                .key("pf-diag-insecure-btn")
                                .role("checkbox")
                                .label(tr_key(lang, MsgKey::BenchInsecureSkipVerify))
                                .px(8.0)
                                .py(4.0)
                                .gap(6.0)
                                .radius(radius::MD)
                                .shrink_by(0.0)
                                .center_y()
                                .fill(if gui.http_diag_insecure_skip_verify {
                                    theme.k8s.failed.bg
                                } else {
                                    k.c.layer_01
                                })
                                .border(
                                    1.0,
                                    if gui.http_diag_insecure_skip_verify {
                                        theme.k8s.failed.border
                                    } else {
                                        k.c.border_weak
                                    },
                                )
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleHttpDiagInsecure);
                                })
                                .child(
                                    icon(
                                        if gui.http_diag_insecure_skip_verify {
                                            &ICON_PF_CHECK_ON
                                        } else {
                                            &ICON_PF_CHECK_OFF
                                        },
                                        14.0,
                                    )
                                    .color(if gui.http_diag_insecure_skip_verify {
                                        theme.k8s.failed.fg
                                    } else {
                                        k.c.text_muted
                                    })
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                                )
                                .child(
                                    text(tr_key(lang, MsgKey::BenchInsecureSkipVerify))
                                        .font(k.ty.small_medium)
                                        .color(if gui.http_diag_insecure_skip_verify {
                                            theme.k8s.failed.fg
                                        } else {
                                            k.c.text_base
                                        })
                                        .shrink_by(0.0),
                                ),
                        )
                        .child(
                            text(tr_key(lang, MsgKey::BenchAirGapLoopbackNote))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        );

        for status in gui.port_forwards.values() {
            let target_str = match &status.spec.target {
                PortForwardTarget::Pod { name, remote_port } => {
                    format!("pod/{name}:{remote_port}")
                }
                PortForwardTarget::Service { name, service_port } => {
                    format!("svc/{name}:{service_port}")
                }
            };
            let is_stopped_or_err = matches!(
                status.state,
                PortForwardState::Stopped | PortForwardState::Error(_)
            );
            let error_detail = match &status.state {
                PortForwardState::Error(msg) => Some(msg.clone()),
                _ => status.last_error.clone().filter(|s| !s.trim().is_empty()),
            };
            let (state_label, state_glyph, health) = match &status.state {
                PortForwardState::Active => (
                    tr(lang, "pf.state_active").to_owned(),
                    StatusGlyph::CircleFilled,
                    HealthLevel::Healthy,
                ),
                PortForwardState::Starting => (
                    tr(lang, "pf.state_starting").to_owned(),
                    StatusGlyph::CirclePartial,
                    HealthLevel::Pending,
                ),
                PortForwardState::Rebinding(r) => (
                    tr_fmt(lang, "pf.state_rebinding", &[("reason", r)]),
                    StatusGlyph::Triangle,
                    HealthLevel::Warning,
                ),
                PortForwardState::Stopped => (
                    tr(lang, "daemon.status.stopped").to_owned(),
                    StatusGlyph::Square,
                    HealthLevel::Unknown,
                ),
                PortForwardState::Error(_) => (
                    tr(lang, "pf.state_error").to_owned(),
                    StatusGlyph::Diamond,
                    HealthLevel::Error,
                ),
            };
            let colors = theme.status_colors(&state_label, health);
            let (primary_url, alias_url) = format_port_forward_urls(
                &status.spec.local_host,
                status.bound_local_port,
                status.spec.friendly_alias.as_deref(),
            );
            let has_alias = alias_url != primary_url;
            let open_url = primary_url.clone();
            let copy_url = primary_url.clone();
            let copy_alias_url = alias_url.clone();
            let restart_spec = status.spec.clone();
            let save_spec = status.spec.clone();
            let bench_id = status.spec.id.clone();
            let diag_id = status.spec.id.clone();
            let stop_id = status.spec.id.clone();
            let remove_id = status.spec.id.clone();

            let mut top_row = row()
                .w_full()
                .min_w(0.0)
                .min_h(if theme.dense {
                    chrome::TABLE_ROW_H_DENSE
                } else {
                    chrome::TABLE_ROW_H
                })
                .gap(spacing::MD)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(primary_url.clone())
                        .font(theme.ty_mono_num)
                        .color(if is_stopped_or_err {
                            k.c.text_muted
                        } else {
                            k.c.text_accent
                        })
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(format!("→ {}/{}", status.spec.namespace, target_str))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(100.0),
                )
                .child(ds_status_pill(&state_label, state_glyph, colors, theme))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "pf.conn_ratio",
                        &[
                            ("active", &status.active_connections.to_string()),
                            ("total", &status.total_connections.to_string()),
                        ],
                    ),
                    theme,
                ));
            if status.failed_dials > 0 {
                top_row = top_row.child(ds_status_pill(
                    &tr_fmt(
                        lang,
                        "pf.failed_dials",
                        &[("count", &status.failed_dials.to_string())],
                    ),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                    theme,
                ));
            }
            let rate_suffix = if status.rx_bytes_per_sec > 0 || status.tx_bytes_per_sec > 0 {
                format!(
                    " ({}/s · {}/s)",
                    format_bytes(lang, status.rx_bytes_per_sec),
                    format_bytes(lang, status.tx_bytes_per_sec)
                )
            } else {
                String::new()
            };
            top_row = top_row.child(chip_pill(
                &format!(
                    "Rx {} / Tx {}{rate_suffix}",
                    format_bytes(lang, status.bytes_in),
                    format_bytes(lang, status.bytes_out)
                ),
                theme,
            ));

            let mut action_row = row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    IconChromeButton::new(
                        format!("pf-open-{}", status.spec.id.0),
                        &ICON_PF_OPEN_EXT,
                        tr(lang, "action.open_browser"),
                        theme,
                    )
                    .box_size(26.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Outline)
                    .disabled(is_stopped_or_err)
                    .tooltip(format!(
                        "{} ({primary_url})",
                        tr(lang, "action.open_browser")
                    ))
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenPortForwardBrowser(open_url.clone()));
                    }),
                )
                .child(
                    IconChromeButton::new(
                        format!("pf-copy-{}", status.spec.id.0),
                        &ICON_PF_COPY,
                        tr(lang, "action.copy"),
                        theme,
                    )
                    .box_size(26.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Ghost)
                    .tooltip(format!("{} {primary_url}", tr(lang, "action.copy")))
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyPortForwardUrl(copy_url.clone()));
                    }),
                );
            if has_alias {
                action_row = action_row.child(
                    Button::new(tr_fmt(lang, "pf.copy_alias", &[("url", &alias_url)]))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CopyPortForwardUrl(copy_alias_url.clone()));
                        })
                        .build(k),
                );
            }
            action_row = action_row
                .child(
                    el().w(1.0)
                        .h(16.0)
                        .fill(k.c.border_muted)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(
                    IconChromeButton::new(
                        format!("pf-restart-{}", status.spec.id.0),
                        &ICON_PF_RESTART,
                        tr(lang, "pf.restart_tunnel"),
                        theme,
                    )
                    .box_size(26.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Outline)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::LaunchSavedPortForward(restart_spec.clone()),
                        );
                    }),
                )
                .child(
                    Button::new(tr(lang, "pf.save_preset_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SavePortForwardPreset(save_spec.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "benchmark.run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_stopped_or_err)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunPortForwardBenchmark(bench_id.clone()));
                        })
                        .build(k)
                        .key(format!("pf-bench-{}", status.spec.id.0)),
                )
                .child(
                    Button::new(tr_key(lang, MsgKey::BenchRunBtn))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(is_stopped_or_err || gui.http_diag_loading)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let raw_path = s.gui().widgets.bench_path_edit.text.trim();
                            let path = if raw_path.is_empty() {
                                "/healthz".to_owned()
                            } else {
                                raw_path.to_owned()
                            };
                            let total_requests = s
                                .gui()
                                .widgets
                                .bench_requests_edit
                                .text
                                .trim()
                                .parse::<u32>()
                                .unwrap_or(20)
                                .clamp(1, 500);
                            let concurrency = s
                                .gui()
                                .widgets
                                .bench_concurrency_edit
                                .text
                                .trim()
                                .parse::<u16>()
                                .unwrap_or(4)
                                .clamp(1, 32);
                            dispatch(
                                s,
                                tx,
                                GuiAction::RunHttpDiagnosticBench {
                                    port_forward_id: diag_id.clone(),
                                    path,
                                    method: "GET".to_owned(),
                                    total_requests,
                                    concurrency,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("pf-diag-run-{}", status.spec.id.0)),
                )
                .child(spacer())
                .child(
                    IconChromeButton::new(
                        format!("pf-stop-{}", status.spec.id.0),
                        &ICON_PF_STOP,
                        tr(lang, "pf.stop_tunnel"),
                        theme,
                    )
                    .box_size(26.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Danger)
                    .disabled(is_stopped_or_err)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StopPortForward(stop_id.clone()));
                    }),
                );

            if is_stopped_or_err {
                action_row = action_row.child(
                    IconChromeButton::new(
                        format!("pf-remove-{}", status.spec.id.0),
                        &ICON_PF_REMOVE,
                        tr(lang, "pf.remove"),
                        theme,
                    )
                    .box_size(26.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Ghost)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissPortForward(remove_id.clone()));
                    }),
                );
            }

            let mut card_inner = col()
                .grow(1.0)
                .min_w(0.0)
                .padding(10.0)
                .gap(7.0)
                .child(top_row)
                .child(h_divider(k.c.border_muted))
                .child(action_row);
            if let Some(err_msg) = error_detail {
                card_inner = card_inner.child(
                    row()
                        .key(format!("pf-error-detail-{}", status.spec.id.0))
                        .w_full()
                        .min_w(0.0)
                        .px(8.0)
                        .py(5.0)
                        .radius(6.0)
                        .fill(theme.k8s.failed.bg)
                        .border(1.0, theme.k8s.failed.border)
                        .child(
                            text(err_msg)
                                .font(theme.ty_mono_code)
                                .color(theme.k8s.failed.fg)
                                .selectable(true)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                );
            }
            let mut card = row()
                .w_full()
                .min_w(0.0)
                .radius(8.0)
                .fill(k.c.layer_01)
                .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
                .child(
                    el().w(3.0)
                        .fill(colors.fg)
                        .radius(2.0)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(card_inner);
            if !theme.card_shadow.is_empty() {
                card = k.elevate(card, &theme.card_shadow);
            }
            list = list.child(card);
        }
    }

    let body = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
        .scroll_bar(k);

    let mut root = col()
        .key("port-forward-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(quick_bar)
        .child(h_divider(k.c.border_weak));
    if let Some(pb) = presets_bar {
        root = root.child(pb).child(h_divider(k.c.border_muted));
    }
    root.child(body)
}

fn render_diagnostic_bench_card<S: GuiHost>(
    diag: &HttpDiagnosticBenchResult,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let base = &diag.base;

    let mut card = card_shell(theme)
        .key("pf-http-diag-result-card")
        .gap(spacing::SM)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!(
                        "{} — {}",
                        tr_key(lang, MsgKey::BenchDiagnosticTab),
                        base.url
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(ds_status_pill(
                    &format!("{:.1} {}", base.requests_per_sec, tr(lang, "benchmark.rps")),
                    StatusGlyph::CircleFilled,
                    theme.k8s.running,
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "pf.bench_ok_ratio",
                        &[
                            ("ok", &base.succeeded.to_string()),
                            ("total", &base.total_requests.to_string()),
                            ("ms", &base.duration_ms.to_string()),
                        ],
                    ),
                    theme,
                )),
        );

    let mut phases = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &format!(
                "{}: {:.1} ms",
                tr_key(lang, MsgKey::BenchDnsLabel),
                diag.dns_ms
            ),
            theme,
        ))
        .child(chip_pill(
            &format!(
                "{}: {:.1} ms",
                tr_key(lang, MsgKey::BenchTcpLabel),
                diag.tcp_connect_ms
            ),
            theme,
        ));
    if let Some(tls_ms) = diag.tls_handshake_ms {
        phases = phases.child(chip_pill(
            &format!("{}: {:.1} ms", tr_key(lang, MsgKey::BenchTlsLabel), tls_ms),
            theme,
        ));
    }
    phases = phases
        .child(chip_pill(
            &format!(
                "{}: p50 {:.1} / p95 {:.1} / p99 {:.1} ms",
                tr_key(lang, MsgKey::BenchTtfbLabel),
                diag.ttfb_p50_ms,
                diag.ttfb_p95_ms,
                diag.ttfb_p99_ms
            ),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "pf.bench_percentiles",
                &[
                    ("p50", &format!("{:.1}", base.p50_ms)),
                    ("p95", &format!("{:.1}", base.p95_ms)),
                    ("p99", &format!("{:.1}", base.p99_ms)),
                ],
            ),
            theme,
        ));
    card = card.child(phases);

    if let Some(tls) = &diag.tls {
        let mut tls_box = col()
            .key("pf-http-diag-tls-summary")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(radius::MD)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr_key(lang, MsgKey::BenchCertSummary))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(ds_status_pill(
                        tr_key(
                            lang,
                            if tls.verified {
                                MsgKey::BenchCertVerified
                            } else {
                                MsgKey::BenchCertUnverified
                            },
                        ),
                        if tls.verified {
                            StatusGlyph::CircleFilled
                        } else {
                            StatusGlyph::Triangle
                        },
                        if tls.verified {
                            theme.k8s.running
                        } else {
                            theme.k8s.pending
                        },
                        theme,
                    ))
                    .child(chip_pill(&tls.protocol_version, theme))
                    .child(chip_pill(&tls.cipher_suite, theme))
                    .child(chip_pill(&format!("chain: {}", tls.chain_length), theme)),
            );
        if !tls.cert_subject.is_empty() {
            tls_box = tls_box.child(
                text(format!("Subject: {}", tls.cert_subject))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        if !tls.cert_issuer.is_empty() {
            tls_box = tls_box.child(
                text(format!("Issuer: {}", tls.cert_issuer))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        if let Some(not_after) = &tls.cert_not_after {
            tls_box = tls_box.child(
                text(format!("Expires: {not_after}"))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        if !tls.san_dns_names.is_empty() {
            tls_box = tls_box.child(
                text(format!("SANs: {}", tls.san_dns_names.join(", ")))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        card = card.child(tls_box);
    }

    if !base.status_counts.is_empty() {
        let mut status_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for (code, count) in &base.status_counts {
            status_row = status_row.child(chip_pill(
                &tr_fmt(
                    lang,
                    "pf.http_status_chip",
                    &[("code", &code.to_string()), ("count", &count.to_string())],
                ),
                theme,
            ));
        }
        card = card.child(status_row);
    }

    if !diag.response_headers_preview.is_empty() {
        let mut hdr_box = col()
            .key("pf-http-diag-headers-preview")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(2.0)
            .radius(radius::MD)
            .fill(k.c.bg_base)
            .border(1.0, k.c.border_muted)
            .child(
                text(tr_key(lang, MsgKey::BenchResponseHeaders))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        for (name, val) in &diag.response_headers_preview {
            hdr_box = hdr_box.child(
                text(format!("{name}: {val}"))
                    .font(theme.ty_mono_code)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        card = card.child(hdr_box);
    }

    card
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_port_forward_url_brackets_ipv6_hosts() {
        assert_eq!(
            format_port_forward_url("127.0.0.1", 8080),
            "http://127.0.0.1:8080"
        );
        assert_eq!(format_port_forward_url("::1", 8080), "http://[::1]:8080");
        assert_eq!(
            format_port_forward_url("fe80::1", 9090),
            "http://[fe80::1]:9090"
        );
        assert_eq!(format_port_forward_url("[::1]", 8080), "http://[::1]:8080");
        assert_eq!(
            format_port_forward_url("localhost", 3000),
            "http://localhost:3000"
        );
    }

    #[test]
    fn format_port_forward_urls_uses_direct_as_primary_and_normalizes_alias() {
        let (primary, alias) = format_port_forward_urls("127.0.0.1", 8080, Some("api.local.test"));
        assert_eq!(primary, "http://127.0.0.1:8080");
        assert_eq!(alias, "http://api.local.test:8080");

        let (p_bare, a_bare) = format_port_forward_urls("127.0.0.1", 8080, Some("web-api"));
        assert_eq!(p_bare, "http://127.0.0.1:8080");
        assert_eq!(a_bare, "http://web-api.localhost:8080");

        let (p2, d2) = format_port_forward_urls("::1", 9090, None);
        assert_eq!(p2, "http://[::1]:9090");
        assert_eq!(d2, "http://[::1]:9090");
    }
}
