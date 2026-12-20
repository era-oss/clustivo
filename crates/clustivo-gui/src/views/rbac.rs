//! RBAC Explorer (`:rbac`): Subject tree (`User`/`Group`/`ServiceAccount`),
//! `Who Can` reverse query filter, and wildcard / `cluster-admin` risk badges.

use clustivo_i18n::tr;
use clustivo_types::{RbacSubjectKind, RbacSubjectNode};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshRbac);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.rbac"),
            "Subjects (Users / Groups / ServiceAccounts) → Bindings → Roles → Rules",
            Some(refresh_btn),
            theme,
        ));

    let Some(tree) = gui
        .active_cluster_state()
        .and_then(|c| c.rbac_tree.as_ref())
    else {
        return content.child(empty_state(
            "RBAC Subject Tree Not Loaded",
            "Click Refresh or press `:rbac` to evaluate effective permissions.",
            theme,
        ));
    };

    // Who Can reverse query bar + Wildcards/cluster-admin risk toggle
    let query_input = TextInput::new(&gui.widgets.rbac_query_edit)
        .placeholder("Who can… e.g. delete pods, secrets, *")
        .label("Who Can query")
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
            Button::new(if gui.rbac_wildcards_only {
                "Wildcard / Admin Only ●"
            } else {
                "Wildcard / Admin Only"
            })
            .variant(if gui.rbac_wildcards_only {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleRbacWildcardsOnly);
            })
            .build(k),
        );
    content = content.child(filter_bar);

    let q_lower = gui.rbac_who_can_query.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = q_lower.split_whitespace().collect();

    let matching: Vec<&RbacSubjectNode> = tree
        .subjects
        .iter()
        .filter(|subj| {
            let has_wildcard = subj.has_cluster_admin
                || subj
                    .bindings
                    .iter()
                    .any(|b| b.rules.iter().any(|r| r.is_wildcard));
            if gui.rbac_wildcards_only && !has_wildcard {
                return false;
            }
            if tokens.is_empty() {
                return true;
            }
            let subj_name = format!(
                "{} {} {:?}",
                subj.namespace.as_deref().unwrap_or(""),
                subj.name,
                subj.kind
            )
            .to_ascii_lowercase();
            let rules_blob: String = subj
                .bindings
                .iter()
                .flat_map(|b| b.rules.iter())
                .map(|r| {
                    format!(
                        "{} {} {}",
                        r.verbs.join(" "),
                        r.resources.join(" "),
                        r.api_groups.join(" ")
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase();
            tokens.iter().all(|tok| {
                subj_name.contains(tok)
                    || rules_blob.contains(tok)
                    || (subj.has_cluster_admin && (*tok == "*" || *tok == "admin"))
            })
        })
        .collect();

    let admin_count = tree.subjects.iter().filter(|s| s.has_cluster_admin).count();
    let wildcard_count = tree
        .subjects
        .iter()
        .filter(|s| {
            s.bindings
                .iter()
                .any(|b| b.rules.iter().any(|r| r.is_wildcard))
        })
        .count();

    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .child(chip_pill(&format!("{} subjects", matching.len()), theme))
            .child(status_pill(
                &format!("{admin_count} cluster-admin"),
                if admin_count > 0 {
                    theme.k8s.failed
                } else {
                    theme.k8s.running
                },
                theme,
            ))
            .child(status_pill(
                &format!("{wildcard_count} wildcard rules"),
                if wildcard_count > 0 {
                    theme.k8s.pending
                } else {
                    theme.k8s.running
                },
                theme,
            )),
    );

    if matching.is_empty() {
        return content.child(empty_state(
            "No Matching RBAC Subjects",
            "Try clearing the Who Can query or disabling the Wildcard-only filter.",
            theme,
        ));
    }

    for subj in matching {
        let subj_id = format!("{:?}:{:?}:{}", subj.kind, subj.namespace, subj.name);
        let is_expanded = gui.rbac_selected_subject.as_deref() == Some(subj_id.as_str())
            || gui.rbac_selected_subject.is_none();
        let has_wildcard = subj
            .bindings
            .iter()
            .any(|b| b.rules.iter().any(|r| r.is_wildcard));

        let kind_label = match subj.kind {
            RbacSubjectKind::User => "User",
            RbacSubjectKind::Group => "Group",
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
        let mut card = card_shell(theme).child(
            row()
                .role("button")
                .label(subj_a11y)
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let next =
                        if s.gui().rbac_selected_subject.as_deref() == Some(click_id.as_str()) {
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
                .child(spacer())
                .child(if subj.has_cluster_admin {
                    status_pill("cluster-admin", theme.k8s.failed, theme)
                } else if has_wildcard {
                    status_pill("wildcard *", theme.k8s.pending, theme)
                } else {
                    chip_pill(&format!("{} bindings", subj.bindings.len()), theme)
                }),
        );

        if is_expanded {
            for binding in &subj.bindings {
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
                                text(format!(
                                    "↳ {} → {} ({})",
                                    binding.binding_name, binding.role_name, binding.role_kind
                                ))
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                            ),
                    );
                for rule in &binding.rules {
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
                    b_col = b_col.child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .child(if rule.is_wildcard {
                                status_pill("RISK *", theme.k8s.failed, theme)
                            } else {
                                chip_pill("rule", theme)
                            })
                            .child(
                                text(rule_str)
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    );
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
