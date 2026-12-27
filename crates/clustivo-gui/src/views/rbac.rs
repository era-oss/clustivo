//! RBAC Explorer (`:rbac`, `T4-40`):
//! - Subject tree (`User`/`Group`/`ServiceAccount`) -> Bindings -> Roles -> Rules
//! - `Who Can` semantic permission evaluator (honoring `cluster-admin`, `*` wildcards,
//!   `resource/*` subresource wildcards, `RoleBinding` namespace scoping, and `resourceNames`)
//! - Escalation risk pills (`RBAC-ADMIN`, `RBAC-WILDCARD`, `RBAC-ESCALATE`, `RBAC-EXEC`)

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, NamespaceScope, RbacRuleEntry, RbacSubjectKind, RbacSubjectNode,
    ResourceKindRef,
};
use rune::{El, Icon, ScrollSpec, Tx, col, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::correlation::{
    build_sa_pod_filter, resolve_rbac_binding_key, resolve_rbac_role_key,
    resolve_service_account_key,
};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_RBAC;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::chrome;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, resource_jump_chip};

static ICON_RBAC_BRANCH: Icon = Icon {
    name: "clustivo-rbac-branch",
    view: 16.0,
    body: r#"<path d="M4.5 2.5V10.5H12.2M9.5 7.8L12.2 10.5L9.5 13.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshRbac);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "nav.rbac"),
            tr(lang, "rbac.subtitle"),
            Some(&ICON_RBAC),
            Some(refresh_btn),
            theme,
        ));

    let is_connecting = gui
        .active_cluster_state()
        .is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    let Some(tree) = gui
        .active_cluster_state()
        .and_then(|c| c.rbac_tree.as_ref())
    else {
        if is_connecting {
            return content.child(skeleton_table_rows(
                6,
                ctx.reduced_motion,
                theme,
                tr(lang, "rbac.loading"),
            ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_RBAC),
            tr(lang, "rbac.empty_title"),
            tr(lang, "rbac.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshRbac);
            }),
        ));
    };

    // Who Can reverse query bar + Wildcards/Escalation risk toggle
    let query_input = TextInput::new(&gui.widgets.rbac_query_edit)
        .placeholder(tr(lang, "rbac.who_can_placeholder"))
        .label(tr(lang, "rbac.who_can_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.rbac_query_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.rbac_query_edit.text.clone();
            dispatch(s, tx, GuiAction::SetRbacWhoCanQuery(val));
        })
        .build(k)
        .grow(1.0)
        .min_w(180.0);

    let filter_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(query_input)
        .child(
            Button::new(tr(lang, "rbac.high_risk_only"))
                .variant(if gui.rbac_wildcards_only {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRbacWildcardsOnly);
                })
                .build(k),
        );
    content = content.child(filter_bar);

    let active_ns = gui.selected_single_namespace();
    let parsed_query = parse_who_can_query(&gui.rbac_who_can_query, active_ns.as_deref());

    let mut admin_count = 0usize;
    let mut wildcard_count = 0usize;
    let mut escalate_count = 0usize;
    let mut exec_count = 0usize;
    let matching: Vec<(&RbacSubjectNode, SubjectRisks)> = tree
        .subjects
        .iter()
        .filter_map(|subj| {
            let risks = detect_subject_risks(subj);
            if risks.admin {
                admin_count += 1;
            }
            if risks.wildcard {
                wildcard_count += 1;
            }
            if risks.escalate {
                escalate_count += 1;
            }
            if risks.exec {
                exec_count += 1;
            }
            if gui.rbac_wildcards_only && !risks.any_risk() {
                return None;
            }
            if subject_matches_query(subj, &parsed_query) {
                Some((subj, risks))
            } else {
                None
            }
        })
        .collect();

    let subj_s = matching.len().to_string();
    let admin_s = admin_count.to_string();
    let wildcard_s = wildcard_count.to_string();
    let escalate_s = escalate_count.to_string();
    let exec_s = exec_count.to_string();
    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "rbac-kpi-subjects",
                    label: tr(lang, "rbac.kpi_subjects"),
                    value: &subj_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "rbac-kpi-admin",
                    label: tr(lang, "rbac.kpi_cluster_admin"),
                    value: &admin_s,
                    value_color: Some(if admin_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
                KpiItem {
                    key: "rbac-kpi-wildcard",
                    label: tr(lang, "rbac.kpi_wildcard"),
                    value: &wildcard_s,
                    value_color: Some(if wildcard_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
                KpiItem {
                    key: "rbac-kpi-escalate",
                    label: tr(lang, "rbac.kpi_escalate"),
                    value: &escalate_s,
                    value_color: Some(if escalate_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
                KpiItem {
                    key: "rbac-kpi-exec",
                    label: tr(lang, "rbac.kpi_exec"),
                    value: &exec_s,
                    value_color: Some(if exec_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("rbac-kpi-strip"),
    );

    if matching.is_empty() {
        let reset_wildcards = gui.rbac_wildcards_only;
        return content.child(empty_state_with_action(
            Some(&ICON_RBAC),
            tr(lang, "rbac.empty_filter_title"),
            tr(lang, "rbac.empty_filter_detail"),
            Some(tr(lang, "shell.ns_clear_filter")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                s.gui_mut().widgets.rbac_query_edit = rune::TextEdit::new("");
                dispatch(s, tx, GuiAction::SetRbacWhoCanQuery(String::new()));
                if reset_wildcards {
                    dispatch(s, tx, GuiAction::ToggleRbacWildcardsOnly);
                }
            }),
        ));
    }

    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };

    for (subj_idx, (subj, risks)) in matching.into_iter().enumerate() {
        let subj_id = format!("{:?}:{:?}:{}", subj.kind, subj.namespace, subj.name);
        // Collapse subjects by default to avoid expanding thousands of rule widgets on load.
        let is_expanded = gui.rbac_selected_subject.as_deref() == Some(subj_id.as_str());

        let kind_label = match subj.kind {
            RbacSubjectKind::User => tr(lang, "helm.values_mode_user"),
            RbacSubjectKind::Group => tr(lang, "rbac.group"),
            RbacSubjectKind::ServiceAccount => "ServiceAccount",
        };
        let display_name = match &subj.namespace {
            Some(ns) => format!("{ns}/{}", subj.name),
            None => subj.name.clone(),
        };

        let click_id = subj_id.clone();
        let subj_a11y = format!(
            "{}: {kind_label} {display_name}",
            tr(lang, "a11y.rbac_subject")
        );
        let mut hdr_row = row()
            .role("button")
            .label(subj_a11y)
            .w_full()
            .min_w(0.0)
            .min_h(row_h)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .on_press(move |s: &mut S, tx: &mut Tx| {
                let next = if s.gui().rbac_selected_subject.as_deref() == Some(click_id.as_str()) {
                    None
                } else {
                    Some(click_id.clone())
                };
                dispatch(s, tx, GuiAction::SelectRbacSubject(next));
            })
            .child(chip_pill(kind_label, theme))
            .child(
                text(display_name)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(120.0),
            )
            .child(spacer());

        if risks.admin {
            hdr_row = hdr_row.child(ds_status_pill(
                "cluster-admin",
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }
        if risks.escalate {
            hdr_row = hdr_row.child(ds_status_pill(
                tr(lang, "rbac.kpi_escalate"),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }
        if risks.exec {
            hdr_row = hdr_row.child(ds_status_pill(
                tr(lang, "rbac.kpi_exec"),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if !risks.admin && risks.wildcard {
            hdr_row = hdr_row.child(ds_status_pill(
                tr(lang, "rbac.wildcard_badge"),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if !risks.any_risk() {
            hdr_row = hdr_row.child(chip_pill(
                &tr_fmt(
                    lang,
                    "rbac.bindings_count",
                    &[("count", &subj.bindings.len().to_string())],
                ),
                theme,
            ));
        }

        // P0-1: Launch ephemeral RBAC impersonation pre-filled with this subject
        let (prefill_user, prefill_groups) = match subj.kind {
            RbacSubjectKind::ServiceAccount => {
                let ns = subj.namespace.as_deref().unwrap_or("default");
                (
                    Some(format!("system:serviceaccount:{ns}:{}", subj.name)),
                    Some(format!(
                        "system:serviceaccounts, system:serviceaccounts:{ns}, system:authenticated"
                    )),
                )
            }
            RbacSubjectKind::User => (
                Some(subj.name.clone()),
                Some("system:authenticated".to_owned()),
            ),
            RbacSubjectKind::Group => (None, Some(subj.name.clone())),
        };
        hdr_row = hdr_row.child(
            Button::new(tr(lang, "impersonation.view_as_sa"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenImpersonationModal {
                            prefill_user: prefill_user.clone(),
                            prefill_groups: prefill_groups.clone(),
                        },
                    );
                })
                .build(k)
                .key(format!("rbac-view-as-{subj_idx}")),
        );

        // U-01: Cross-view correlation actions for ServiceAccount subjects
        if subj.kind == RbacSubjectKind::ServiceAccount {
            let sa_key = resolve_service_account_key(
                gui,
                &tree.cluster_id,
                subj.namespace.as_deref(),
                &subj.name,
            );
            let sa_filter = build_sa_pod_filter(&subj.name);
            let sa_ns = subj.namespace.clone();
            let sa_key_kubeconfig = sa_key.clone();
            hdr_row = hdr_row
                .child(resource_jump_chip(
                    tr(lang, "rbac.inspect_sa"),
                    sa_key,
                    InspectorTab::Overview,
                    format!("rbac-sa-inspect-{subj_idx}"),
                    ctx,
                ))
                .child(
                    Button::new(tr(lang, "nav.pods"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            if let Some(ns) = &sa_ns {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SelectNamespace(NamespaceScope::Named(ns.clone())),
                                );
                            }
                            dispatch(s, tx, GuiAction::SelectResourceKind(ResourceKindRef::pod()));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                            s.gui_mut().widgets.filter_edit =
                                rune::TextEdit::new(sa_filter.clone());
                            dispatch(s, tx, GuiAction::SetFilterQuery(sa_filter.clone()));
                        })
                        .build(k)
                        .key(format!("rbac-sa-pods-{subj_idx}")),
                )
                .child(
                    Button::new(tr(lang, "nav.attack_paths"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::AttackPaths));
                            dispatch(s, tx, GuiAction::AnalyzeAttackPaths);
                        })
                        .build(k)
                        .key(format!("rbac-sa-attack-paths-{subj_idx}")),
                )
                .child(
                    Button::new(tr(lang, "rbac.export_kubeconfig"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: sa_key_kubeconfig.clone(),
                                    tab: InspectorTab::Actions,
                                },
                            );
                            dispatch(s, tx, GuiAction::ExportSaKubeconfig);
                        })
                        .build(k)
                        .key(format!("rbac-sa-kubeconfig-{subj_idx}")),
                );
        }

        let mut card = card_shell(theme).child(hdr_row);

        if is_expanded {
            for (b_idx, binding) in subj.bindings.iter().enumerate() {
                let scope_note = match &binding.binding_namespace {
                    Some(ns) => format!("ns:{ns}"),
                    None => tr(lang, "rbac.cluster_wide").to_owned(),
                };
                let binding_key = resolve_rbac_binding_key(
                    gui,
                    &tree.cluster_id,
                    &binding.binding_name,
                    binding.binding_namespace.as_deref(),
                );
                let role_key = resolve_rbac_role_key(
                    gui,
                    &tree.cluster_id,
                    &binding.role_kind,
                    &binding.role_name,
                    binding.binding_namespace.as_deref(),
                );
                let mut b_col = col()
                    .w_full()
                    .min_w(0.0)
                    .pl(12.0)
                    .py(4.0)
                    .gap(3.0)
                    .radius(6.0)
                    .fill(k.c.bg_base)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                icon(&ICON_RBAC_BRANCH, 13.0)
                                    .color(k.c.text_muted)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(resource_jump_chip(
                                &binding.binding_name,
                                binding_key,
                                InspectorTab::Yaml,
                                format!("rbac-binding-yaml-{subj_idx}-{b_idx}"),
                                ctx,
                            ))
                            .child(text("→").font(k.ty.small_medium).color(k.c.text_muted))
                            .child(resource_jump_chip(
                                &format!("{} ({})", binding.role_name, binding.role_kind),
                                role_key,
                                InspectorTab::Yaml,
                                format!("rbac-role-yaml-{subj_idx}-{b_idx}"),
                                ctx,
                            ))
                            .child(chip_pill(&scope_note, theme)),
                    );
                for rule in binding.rules.iter() {
                    let rule_str = format!(
                        "[{}] {} (group: {})",
                        rule.verbs.join(", "),
                        rule.resources.join(", "),
                        if rule.api_groups.is_empty()
                            || rule.api_groups.iter().all(String::is_empty)
                        {
                            "core".to_owned()
                        } else {
                            rule.api_groups.join(", ")
                        }
                    );
                    let mut rule_row = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y();
                    if rule_has_escalation(rule) {
                        rule_row = rule_row.child(ds_status_pill(
                            tr(lang, "rbac.kpi_escalate"),
                            StatusGlyph::Diamond,
                            theme.k8s.failed,
                            theme,
                        ));
                    } else if rule_has_exec(rule) {
                        rule_row = rule_row.child(ds_status_pill(
                            tr(lang, "rbac.kpi_exec"),
                            StatusGlyph::Triangle,
                            theme.k8s.pending,
                            theme,
                        ));
                    } else if rule.is_wildcard {
                        rule_row = rule_row.child(ds_status_pill(
                            tr(lang, "rbac.risk_wildcard"),
                            StatusGlyph::Diamond,
                            theme.k8s.failed,
                            theme,
                        ));
                    } else {
                        rule_row = rule_row.child(chip_pill(tr(lang, "rbac.rule_label"), theme));
                    }
                    rule_row = rule_row.child(
                        text(rule_str)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    );
                    b_col = b_col.child(rule_row);
                }
                card = card.child(b_col);
            }
        }
        content = content.child(card);
    }

    col()
        .key("rbac-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SubjectRisks {
    admin: bool,
    wildcard: bool,
    escalate: bool,
    exec: bool,
}

impl SubjectRisks {
    const fn any_risk(self) -> bool {
        self.admin || self.wildcard || self.escalate || self.exec
    }
}

fn rule_has_escalation(rule: &RbacRuleEntry) -> bool {
    rule.verbs
        .iter()
        .any(|v| matches!(v.as_str(), "impersonate" | "bind" | "escalate"))
}

fn rule_has_exec(rule: &RbacRuleEntry) -> bool {
    rule.resources
        .iter()
        .any(|res| res == "pods/exec" || res == "pods/*")
        && rule.verbs.iter().any(|v| v == "create" || v == "*")
}

/// Evaluates RBAC escalation risks matching `clustivo_analysis::rbac::detect_rbac_escalation_risks` (`T4-40`).
fn detect_subject_risks(subj: &RbacSubjectNode) -> SubjectRisks {
    let mut risks = SubjectRisks {
        admin: subj.has_cluster_admin,
        ..Default::default()
    };
    for b in &subj.bindings {
        for r in b.rules.iter() {
            if r.is_wildcard {
                risks.wildcard = true;
            }
            if rule_has_escalation(r) {
                risks.escalate = true;
            }
            if rule_has_exec(r) {
                risks.exec = true;
            }
        }
    }
    risks
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WhoCanQuery {
    Empty,
    /// Structured `<verb> <resource>` query with optional namespace scope.
    VerbResource {
        verb: String,
        resource: String,
        namespace: Option<String>,
    },
    /// Single token matching either subject name OR any semantic permission on that verb/resource.
    SingleToken {
        token: String,
        namespace: Option<String>,
    },
}

fn parse_who_can_query(raw: &str, default_ns: Option<&str>) -> WhoCanQuery {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if tokens.is_empty() {
        return WhoCanQuery::Empty;
    }
    if tokens.len() >= 2 {
        let verb = tokens[0].to_ascii_lowercase();
        let resource = tokens[1].to_ascii_lowercase();
        let ns = if tokens.len() >= 4 && tokens[2].eq_ignore_ascii_case("in") {
            Some(tokens[3].to_owned())
        } else {
            default_ns.map(str::to_owned)
        };
        WhoCanQuery::VerbResource {
            verb,
            resource,
            namespace: ns,
        }
    } else {
        WhoCanQuery::SingleToken {
            token: tokens[0].to_ascii_lowercase(),
            namespace: default_ns.map(str::to_owned),
        }
    }
}

fn rbac_resource_matches(rule_res: &str, target_res: &str) -> bool {
    if rule_res == "*" || rule_res.eq_ignore_ascii_case(target_res) {
        return true;
    }
    if let Some((rule_parent, rule_sub)) = rule_res.split_once('/')
        && rule_sub == "*"
        && let Some((target_parent, _)) = target_res.split_once('/')
    {
        return rule_parent.eq_ignore_ascii_case(target_parent);
    }
    false
}

/// Semantic `who_can` check matching `clustivo_analysis::rbac::who_can` (`T4-40`).
fn subject_can(
    subj: &RbacSubjectNode,
    verb: &str,
    resource: &str,
    namespace: Option<&str>,
) -> bool {
    if subj.has_cluster_admin {
        return true;
    }
    for b in &subj.bindings {
        let scope_ok = match (namespace, b.binding_namespace.as_deref()) {
            (Some(req_ns), Some(b_ns)) => req_ns == b_ns,
            (None, _) | (_, None) => true,
        };
        if !scope_ok {
            continue;
        }
        let binding_grants_cluster_admin =
            b.role_name == "cluster-admin" && b.binding_namespace.is_none();
        if binding_grants_cluster_admin {
            return true;
        }
        let rule_matches = b.rules.iter().any(|r| {
            if !r.resource_names.is_empty() {
                return false;
            }
            let verb_ok = r
                .verbs
                .iter()
                .any(|v| v == "*" || v.eq_ignore_ascii_case(verb));
            let res_ok = r
                .resources
                .iter()
                .any(|res| rbac_resource_matches(res, resource));
            verb_ok && res_ok
        });
        if rule_matches {
            return true;
        }
    }
    false
}

fn subject_matches_query(subj: &RbacSubjectNode, query: &WhoCanQuery) -> bool {
    match query {
        WhoCanQuery::Empty => true,
        WhoCanQuery::VerbResource {
            verb,
            resource,
            namespace,
        } => subject_can(subj, verb, resource, namespace.as_deref()),
        WhoCanQuery::SingleToken { token, namespace } => {
            // Check subject identity match first
            let subj_ident = format!(
                "{} {} {:?}",
                subj.namespace.as_deref().unwrap_or(""),
                subj.name,
                subj.kind
            )
            .to_ascii_lowercase();
            if subj_ident.contains(token.as_str()) {
                return true;
            }
            // Semantic Who-Can check for single-token resource or verb (always catches cluster-admin & `*`!)
            let is_common_verb = matches!(
                token.as_str(),
                "get"
                    | "list"
                    | "watch"
                    | "create"
                    | "update"
                    | "patch"
                    | "delete"
                    | "deletecollection"
                    | "impersonate"
                    | "bind"
                    | "escalate"
                    | "*"
            );
            if is_common_verb {
                subject_can(subj, token, "*", namespace.as_deref())
                    || subj.bindings.iter().any(|b| {
                        let scope_ok = match (namespace.as_deref(), b.binding_namespace.as_deref())
                        {
                            (Some(req_ns), Some(b_ns)) => req_ns == b_ns,
                            (None, _) | (_, None) => true,
                        };
                        scope_ok
                            && b.rules.iter().any(|r| {
                                r.verbs
                                    .iter()
                                    .any(|v| v == "*" || v.eq_ignore_ascii_case(token))
                            })
                    })
            } else {
                // Treat token as resource (e.g. `secrets`, `pods/exec`): any verb on that resource
                if subj.has_cluster_admin {
                    return true;
                }
                subj.bindings.iter().any(|b| {
                    let scope_ok = match (namespace.as_deref(), b.binding_namespace.as_deref()) {
                        (Some(req_ns), Some(b_ns)) => req_ns == b_ns,
                        (None, _) | (_, None) => true,
                    };
                    if !scope_ok {
                        return false;
                    }
                    (b.role_name == "cluster-admin" && b.binding_namespace.is_none())
                        || b.rules.iter().any(|r| {
                            r.resources
                                .iter()
                                .any(|res| rbac_resource_matches(res, token))
                        })
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::RbacBindingEntry;

    #[test]
    fn who_can_catches_cluster_admin_wildcards_and_subresources() {
        let admin = RbacSubjectNode {
            kind: RbacSubjectKind::User,
            name: "ops-admin".to_owned(),
            namespace: None,
            has_cluster_admin: true,
            bindings: vec![RbacBindingEntry {
                binding_name: "ops-admin-crb".to_owned(),
                binding_namespace: None,
                role_kind: "ClusterRole".to_owned(),
                role_name: "cluster-admin".to_owned(),
                rules: std::sync::Arc::from([]),
            }],
        };
        let wildcard_sa = RbacSubjectNode {
            kind: RbacSubjectKind::ServiceAccount,
            name: "deployer".to_owned(),
            namespace: Some("prod".to_owned()),
            has_cluster_admin: false,
            bindings: vec![RbacBindingEntry {
                binding_name: "deployer-rb".to_owned(),
                binding_namespace: Some("prod".to_owned()),
                role_kind: "Role".to_owned(),
                role_name: "power".to_owned(),
                rules: std::sync::Arc::from([RbacRuleEntry {
                    api_groups: vec!["".to_owned()],
                    resources: vec!["pods/*".to_owned()],
                    verbs: vec!["*".to_owned()],
                    resource_names: Vec::new(),
                    is_wildcard: true,
                }]),
            }],
        };
        let q = parse_who_can_query("create pods/exec", Some("prod"));
        assert!(subject_matches_query(&admin, &q));
        assert!(subject_matches_query(&wildcard_sa, &q));

        // RoleBinding in `prod` must not grant permissions in `staging`.
        let q_staging = parse_who_can_query("create pods/exec", Some("staging"));
        assert!(subject_matches_query(&admin, &q_staging));
        assert!(!subject_matches_query(&wildcard_sa, &q_staging));
    }

    #[test]
    fn detect_subject_risks_flags_escalate_and_exec() {
        let subj = RbacSubjectNode {
            kind: RbacSubjectKind::ServiceAccount,
            name: "debug-bot".to_owned(),
            namespace: Some("ops".to_owned()),
            has_cluster_admin: false,
            bindings: vec![RbacBindingEntry {
                binding_name: "debug-rb".to_owned(),
                binding_namespace: Some("ops".to_owned()),
                role_kind: "Role".to_owned(),
                role_name: "debugger".to_owned(),
                rules: std::sync::Arc::from([
                    RbacRuleEntry {
                        api_groups: vec!["".to_owned()],
                        resources: vec!["pods/exec".to_owned()],
                        verbs: vec!["create".to_owned()],
                        resource_names: Vec::new(),
                        is_wildcard: false,
                    },
                    RbacRuleEntry {
                        api_groups: vec!["rbac.authorization.k8s.io".to_owned()],
                        resources: vec!["roles".to_owned()],
                        verbs: vec!["escalate".to_owned()],
                        resource_names: Vec::new(),
                        is_wildcard: false,
                    },
                ]),
            }],
        };
        let risks = detect_subject_risks(&subj);
        assert!(risks.exec);
        assert!(risks.escalate);
        assert!(!risks.admin);
    }
}
