//! Resilient Port-Forward Manager Dock view (`:pf`, `F-09.1` – `F-09.3`):
//! - Real OS browser `Open` (`open_external_url`) + real OS clipboard `Copy` (`copy_to_clipboard`)
//! - Save Preset (`SavePortForwardPreset`) & SQLite Saved Presets quick-launch strip
//! - Built-in `hey`-style HTTP Burst Benchmark (`Ctrl+b`, `RunHttpBenchmark`) displaying RPS,
//!   status code distribution, and p50/p95/p99 latency results!

use clustivo_i18n::{format_bytes, tr};
use clustivo_types::{
    HealthLevel, PortForwardId, PortForwardSpec, PortForwardState, PortForwardTarget,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{BarChart, Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, RbacPerm};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill};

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
        .label("Target resource")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_target_edit)
        .build(k)
        .w(165.0);
    let remote_input = TextInput::new(&gui.widgets.pf_remote_port_edit)
        .placeholder("8080")
        .label("Remote port")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_remote_port_edit)
        .build(k)
        .w(68.0);
    let local_input = TextInput::new(&gui.widgets.pf_local_port_edit)
        .placeholder("0=auto")
        .label("Local port")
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
        .px(12.0)
        .py(6.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(lang, "nav.port_forwards"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .shrink_by(0.0),
        )
        .child(status_pill(
            &format!("{active_count} active"),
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
            Button::new(if ipv6_bind { "[::1] ●" } else { "[::1]" })
                .variant(if ipv6_bind {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    let st = &mut s.gui_mut().view_states.port_forward;
                    st.ipv6_bind = !st.ipv6_bind;
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("pf-ipv6-bind-toggle"),
        )
        .child(
            text(if ipv6_bind { "[::1]:" } else { "127.0.0.1:" })
                .font(theme.ty_mono_num)
                .color(k.c.text_muted),
        )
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
                text("Saved Presets:")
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
                        Button::new(format!("▶ {label}"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::LaunchSavedPortForward(spec_click.clone()),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DeletePortForwardPreset(del_id.clone()));
                            })
                            .build(k)
                            .key(format!("pf-preset-delete-{}", spec.id.0))
                            .label(format!("Delete preset {label}")),
                    ),
            );
        }
        Some(bar)
    };

    let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);

    // HTTP Burst Benchmark Results Card (`F-09.3`)
    if let Some(bench) = &gui.last_benchmark {
        let mut status_summary = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for (code, count) in &bench.status_counts {
            status_summary =
                status_summary.child(chip_pill(&format!("HTTP {code}: {count}"), theme));
        }
        let mut bench_card = card_shell(theme)
            .key("pf-benchmark-result-card")
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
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
                    .child(status_pill(
                        &format!(
                            "{:.1} {}",
                            bench.requests_per_sec,
                            tr(lang, "benchmark.rps")
                        ),
                        theme.k8s.running,
                        theme,
                    ))
                    .child(chip_pill(
                        &format!(
                            "p50 {:.1}ms • p95 {:.1}ms • p99 {:.1}ms",
                            bench.p50_ms, bench.p95_ms, bench.p99_ms
                        ),
                        theme,
                    ))
                    .child(chip_pill(
                        &format!(
                            "{}/{} ok ({}ms)",
                            bench.succeeded, bench.total_requests, bench.duration_ms
                        ),
                        theme,
                    )),
            )
            .child(status_summary);
        if !bench.histogram_buckets.is_empty() {
            let mut hist = BarChart::new("pf-benchmark-histogram")
                .label("HTTP benchmark latency histogram")
                .height(110.0)
                .color(k.c.text_accent)
                .format(|v| format!("{v:.0}"));
            for (bucket_label, count) in &bench.histogram_buckets {
                hist = hist.bar(bucket_label.clone(), *count as f32);
            }
            bench_card = bench_card.child(hist.build(k));
        }
        list = list.child(bench_card);
    }

    if gui.port_forwards.is_empty() {
        list = list.child(empty_state(
            "No Active Port-Forwards",
            "Use the Quick Create bar above or press `f` on any Pod/Service to launch an auto-reconnecting tunnel.",
            theme,
        ));
    } else {
        // Inline Benchmark target parameters bar
        let bench_path = TextInput::new(&gui.widgets.bench_path_edit)
            .placeholder("/healthz")
            .label("Benchmark path")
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
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text("Benchmark (Ctrl+B): path")
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                )
                .child(bench_path)
                .child(text("N:").font(k.ty.small).color(k.c.text_muted))
                .child(bench_reqs)
                .child(text("C:").font(k.ty.small).color(k.c.text_muted))
                .child(bench_conc),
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
            let (state_label, health) = match &status.state {
                PortForwardState::Active => ("Active".to_owned(), HealthLevel::Healthy),
                PortForwardState::Starting => ("Starting".to_owned(), HealthLevel::Pending),
                PortForwardState::Rebinding(r) => (format!("Rebinding: {r}"), HealthLevel::Warning),
                PortForwardState::Stopped => ("Stopped".to_owned(), HealthLevel::Unknown),
                PortForwardState::Error(_) => ("Error".to_owned(), HealthLevel::Error),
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
            let stop_id = status.spec.id.clone();
            let remove_id = status.spec.id.clone();

            let mut top_row = row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    el().size(7.0, 7.0)
                        .radius(3.5)
                        .fill(colors.fg)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(
                    text(primary_url)
                        .font(theme.ty_mono_num)
                        .color(if is_stopped_or_err {
                            k.c.text_muted
                        } else {
                            k.c.text_accent
                        })
                        .shrink_by(0.0),
                )
                .child(
                    text(format!("→ {}/{}", status.spec.namespace, target_str))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(100.0),
                )
                .child(status_pill(&state_label, colors, theme))
                .child(chip_pill(
                    &format!(
                        "{} active / {} total",
                        status.active_connections, status.total_connections
                    ),
                    theme,
                ));
            if status.failed_dials > 0 {
                top_row = top_row.child(status_pill(
                    &format!("{} failed dials", status.failed_dials),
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
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "action.open_browser"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_stopped_or_err)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenPortForwardBrowser(open_url.clone()));
                        })
                        .build(k)
                        .key(format!("pf-open-{}", status.spec.id.0)),
                )
                .child(
                    Button::new(tr(lang, "action.copy"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CopyPortForwardUrl(copy_url.clone()));
                        })
                        .build(k),
                );
            if has_alias {
                action_row = action_row.child(
                    Button::new(format!("Copy {alias_url}"))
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
                    Button::new("Restart")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::LaunchSavedPortForward(restart_spec.clone()),
                            );
                        })
                        .build(k)
                        .key(format!("pf-restart-{}", status.spec.id.0)),
                )
                .child(
                    Button::new("Save Preset")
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
                .child(spacer())
                .child(
                    Button::new("Stop")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(is_stopped_or_err)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StopPortForward(stop_id.clone()));
                        })
                        .build(k)
                        .key(format!("pf-stop-{}", status.spec.id.0)),
                );

            if is_stopped_or_err {
                action_row = action_row.child(
                    Button::new(format!("× {}", tr(lang, "pf.remove")))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DismissPortForward(remove_id.clone()));
                        })
                        .build(k)
                        .key(format!("pf-remove-{}", status.spec.id.0))
                        .label(tr(lang, "pf.remove")),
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
