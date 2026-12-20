//! Resilient Port-Forward Manager Dock view (`:pf`, `F-09.1` – `F-09.3`):
//! - Real OS browser `Open` (`open_external_url`) + real OS clipboard `Copy` (`copy_to_clipboard`)
//! - Save Preset (`SavePortForwardPreset`) & SQLite Saved Presets quick-launch strip
//! - Built-in `hey`-style HTTP Burst Benchmark (`Ctrl+b`, `RunHttpBenchmark`) displaying RPS,
//!   status code distribution, and p50/p95/p99 latency results!

use clustivo_i18n::{format_bytes, tr};
use clustivo_types::{HealthLevel, PortForwardState, PortForwardTarget};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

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
    let quick_bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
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
        .child(
            Button::new(if gui.pf_draft_is_service {
                "Service"
            } else {
                "Pod"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::TogglePfTargetKind);
            })
            .build(k),
        )
        .child(target_input)
        .child(text(":").font(theme.ty_mono_num).color(k.c.text_muted))
        .child(remote_input)
        .child(text("→ 127.0.0.1:").font(k.ty.small).color(k.c.text_muted))
        .child(local_input)
        .child(
            Button::new(tr(lang, "action.port_forward"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(pf_gate.is_some())
                .help(pf_gate.unwrap_or(tr(lang, "action.port_forward")))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartQuickPortForward);
                })
                .build(k),
        )
        .child(spacer())
        .child(chip_pill(
            &format!("{} active", gui.port_forwards.len()),
            theme,
        ));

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
            bar = bar.child(
                Button::new(format!("▶ {label}"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::LaunchSavedPortForward(spec_click.clone()));
                    })
                    .build(k),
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
        list = list.child(
            card_shell(theme)
                .key("pf-benchmark-result-card")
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
                .child(status_summary),
        );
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
            let (state_label, health) = match &status.state {
                PortForwardState::Active => ("Active".to_owned(), HealthLevel::Healthy),
                PortForwardState::Starting => ("Starting".to_owned(), HealthLevel::Pending),
                PortForwardState::Rebinding(r) => (format!("Rebinding: {r}"), HealthLevel::Warning),
                PortForwardState::Stopped => ("Stopped".to_owned(), HealthLevel::Unknown),
                PortForwardState::Error(e) => (format!("Error: {e}"), HealthLevel::Error),
            };
            let colors = theme.status_colors(&state_label, health);
            let url = format_port_forward_url(&status.spec.local_host, status.bound_local_port);
            let open_url = url.clone();
            let copy_url = url.clone();
            let save_spec = status.spec.clone();
            let bench_id = status.spec.id.clone();
            let stop_id = status.spec.id.clone();

            list = list.child(
                card_shell(theme).child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(url)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_accent)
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
                            &format!("{} conn", status.active_connections),
                            theme,
                        ))
                        .child(chip_pill(
                            &format!(
                                "Rx {} / Tx {}",
                                format_bytes(lang, status.bytes_in),
                                format_bytes(lang, status.bytes_out)
                            ),
                            theme,
                        ))
                        .child(
                            Button::new(tr(lang, "action.open_browser"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::OpenPortForwardBrowser(open_url.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "action.copy"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyPortForwardUrl(copy_url.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("Save Preset")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SavePortForwardPreset(save_spec.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "benchmark.run"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RunPortForwardBenchmark(bench_id.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("Stop")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::StopPortForward(stop_id.clone()));
                                })
                                .build(k),
                        ),
                ),
            );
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
}
