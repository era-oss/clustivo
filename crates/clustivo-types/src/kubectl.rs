//! Pure deterministic `kubectl` command builder and POSIX shell quoting utilities (`P1-1`, `SEC-KC`).
//!
//! Zero I/O, zero async runtime, and zero UI dependencies. Placed in Layer 0 so both
//! `clustivo-platform` / `clustivo-k8s` (`chmod 600` remediation) and `clustivo-gui`
//! (`Copy as kubectl`) share a single audited quoting implementation.

use serde::{Deserialize, Serialize};

use crate::identity::ObjectKey;
use crate::impersonation::ImpersonationSpec;

/// Supported `kubectl` subcommands for universal `Copy as kubectl` (`P1-1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KubectlCommandKind {
    #[default]
    Get,
    Describe,
    Logs,
    Exec,
    PortForward,
    Scale,
    RolloutRestart,
    Delete,
    Diff,
}

/// Structured specification for generating a copy-safe `kubectl` command (`P1-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubectlCommandSpec {
    pub kind: KubectlCommandKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default)]
    pub follow: bool,
    #[serde(default)]
    pub previous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_lines: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<i32>,
    #[serde(default)]
    pub force: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonation: Option<ImpersonationSpec>,
}

/// Removes all Unicode/ASCII control characters (`char::is_control`) so copied commands
/// can never smuggle `\0`, `\r`, `\n`, or terminal escape sequences.
fn strip_control_chars(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn is_bare_safe_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '=' | '@' | '+' | ',' | '-')
}

fn is_bare_safe_tilde_path(s: &str) -> bool {
    if !s.starts_with("~/") || s.len() <= 2 {
        return false;
    }
    s[2..]
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'))
}

/// Strict POSIX single-quote escaping: strips all control characters, wraps in `'...'`,
/// and escapes embedded single quotes as `'\''`.
#[must_use]
pub fn shell_quote_posix(arg: &str) -> String {
    let clean = strip_control_chars(arg);
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('\'');
    for ch in clean.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Safe token formatter: leaves non-empty `[A-Za-z0-9_./:=@+,-]` bare after stripping control
/// characters, and quotes everything else with [`shell_quote_posix`]. Empty string returns `''`.
#[must_use]
pub fn shell_quote_if_needed(arg: &str) -> String {
    let clean = strip_control_chars(arg);
    if clean.is_empty() {
        return "''".to_owned();
    }
    if clean.chars().all(is_bare_safe_char) {
        clean
    } else {
        shell_quote_posix(&clean)
    }
}

/// Formats a copy-safe `chmod 600` remediation command for kubeconfig permission checks (`SEC-KC`).
///
/// Emits bare `chmod 600 ~/.kube/config` **only** when `display_path` starts with `~/` and
/// contains strictly bare-safe characters (`[A-Za-z0-9_./-]`), because POSIX shells do not expand
/// `~` inside single quotes. Otherwise quotes `full_path` with [`shell_quote_posix`], adding `--`
/// when `full_path` starts with `-`.
#[must_use]
pub fn format_chmod_600_command(full_path: &str, display_path: Option<&str>) -> String {
    format_chmod_600_command_many([(full_path, display_path)])
        .unwrap_or_else(|| "chmod 600 ''".to_owned())
}

/// Formats a single copy-safe `chmod 600` remediation command covering one or more kubeconfig
/// files (`SEC-KC`).
///
/// Each entry uses bare `~/.kube/...` when `display_path` contains only bare-safe characters
/// (`[A-Za-z0-9_./-]`) so tilde expansion works in POSIX shells, and POSIX single-quoting
/// otherwise. If any quoted path starts with `-`, inserts `--` before all path arguments so
/// `chmod` never parses a filename as an option flag.
#[must_use]
pub fn format_chmod_600_command_many<'a>(
    paths: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> Option<String> {
    let mut args = Vec::new();
    let mut needs_double_dash = false;
    for (full_path, display_path) in paths {
        if let Some(disp) = display_path
            && is_bare_safe_tilde_path(disp)
        {
            args.push(disp.to_owned());
            continue;
        }
        let clean = strip_control_chars(full_path);
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('-') {
            needs_double_dash = true;
        }
        args.push(shell_quote_posix(&clean));
    }
    if args.is_empty() {
        return None;
    }
    let prefix = if needs_double_dash {
        "chmod 600 -- "
    } else {
        "chmod 600 "
    };
    Some(format!("{prefix}{}", args.join(" ")))
}

fn push_eq_flag(argv: &mut Vec<String>, flag: &str, raw: Option<&str>) {
    let Some(val) = raw else {
        return;
    };
    let clean = strip_control_chars(val);
    if !clean.is_empty() {
        argv.push(format!("{flag}={clean}"));
    }
}

fn push_impersonation_flags(argv: &mut Vec<String>, impersonation: Option<&ImpersonationSpec>) {
    let Some(imp) = impersonation else {
        return;
    };
    push_eq_flag(argv, "--as", Some(&imp.user));
    for group in &imp.groups {
        push_eq_flag(argv, "--as-group", Some(group));
    }
    push_eq_flag(argv, "--as-uid", imp.uid.as_deref());
    // Intentionally omit `imp.extra`: `kubectl` has no `--as-extra` flag.
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(strip_control_chars).filter(|s| !s.is_empty())
}

fn push_positional_name(argv: &mut Vec<String>, name: &str) {
    if name.starts_with('-') {
        argv.push("--".to_owned());
    }
    argv.push(name.to_owned());
}

fn format_target(kind: Option<&str>, name: &str, omit_pod_prefix: bool) -> String {
    match kind {
        Some(k) if !k.is_empty() => {
            if omit_pod_prefix && (k.eq_ignore_ascii_case("pod") || k.eq_ignore_ascii_case("pods"))
            {
                name.to_owned()
            } else {
                format!("{k}/{name}")
            }
        }
        _ => name.to_owned(),
    }
}

/// Deterministic `kubectl` argv builder (`["kubectl", ...]`).
///
/// Uses `=`-attached flags (`--context=`, `--namespace=`, `--container=`, `--selector=`, `-o=`,
/// `--as=`, `--as-group=`, `--as-uid=`), strips all `char::is_control()` characters, emits `--`
/// before `Exec` command arguments and before any resource name starting with `-`, and omits
/// `ImpersonationSpec.extra` (unsupported by `kubectl`).
#[must_use]
pub fn build_kubectl_argv(spec: &KubectlCommandSpec) -> Vec<String> {
    let mut argv = vec!["kubectl".to_owned()];
    let resource_kind = clean_opt(spec.resource_kind.as_deref());
    let resource_name = clean_opt(spec.resource_name.as_deref());

    match spec.kind {
        KubectlCommandKind::Get => {
            argv.push("get".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            push_eq_flag(&mut argv, "--selector", spec.label_selector.as_deref());
            push_eq_flag(&mut argv, "-o", spec.output_format.as_deref());
            if let Some(kind) = resource_kind.as_deref() {
                argv.push(kind.to_owned());
            }
            if let Some(name) = resource_name.as_deref() {
                push_positional_name(&mut argv, name);
            }
        }
        KubectlCommandKind::Describe => {
            argv.push("describe".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            push_eq_flag(&mut argv, "--selector", spec.label_selector.as_deref());
            if let Some(kind) = resource_kind.as_deref() {
                argv.push(kind.to_owned());
            }
            if let Some(name) = resource_name.as_deref() {
                push_positional_name(&mut argv, name);
            }
        }
        KubectlCommandKind::Logs => {
            argv.push("logs".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            push_eq_flag(&mut argv, "--container", spec.container.as_deref());
            if spec.follow {
                argv.push("-f".to_owned());
            }
            if spec.previous {
                argv.push("-p".to_owned());
            }
            if let Some(tail) = spec.tail_lines {
                argv.push(format!("--tail={tail}"));
            }
            push_eq_flag(&mut argv, "--selector", spec.label_selector.as_deref());
            if let Some(name) = resource_name.as_deref() {
                let target = format_target(resource_kind.as_deref(), name, true);
                push_positional_name(&mut argv, &target);
            }
        }
        KubectlCommandKind::Exec => {
            argv.push("exec".to_owned());
            argv.push("-it".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            push_eq_flag(&mut argv, "--container", spec.container.as_deref());
            if let Some(name) = resource_name.as_deref() {
                push_positional_name(&mut argv, name);
            }
            argv.push("--".to_owned());
            let mut pushed_cmd = false;
            if let Some(cmd) = &spec.exec_command {
                for part in cmd {
                    let clean = strip_control_chars(part);
                    if !clean.is_empty() {
                        argv.push(clean);
                        pushed_cmd = true;
                    }
                }
            }
            if !pushed_cmd {
                argv.push("/bin/sh".to_owned());
            }
        }
        KubectlCommandKind::PortForward => {
            argv.push("port-forward".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            if let Some(name) = resource_name.as_deref() {
                let target = format_target(resource_kind.as_deref(), name, false);
                push_positional_name(&mut argv, &target);
            }
            match (spec.local_port, spec.remote_port) {
                (Some(local), Some(remote)) => argv.push(format!("{local}:{remote}")),
                (None, Some(remote)) => argv.push(format!("{remote}:{remote}")),
                (Some(local), None) => argv.push(format!("{local}:{local}")),
                (None, None) => {}
            }
        }
        KubectlCommandKind::Scale => {
            argv.push("scale".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            if let Some(replicas) = spec.replicas {
                argv.push(format!("--replicas={replicas}"));
            }
            if let Some(kind) = resource_kind.as_deref() {
                argv.push(kind.to_owned());
            }
            if let Some(name) = resource_name.as_deref() {
                push_positional_name(&mut argv, name);
            }
        }
        KubectlCommandKind::RolloutRestart => {
            argv.push("rollout".to_owned());
            argv.push("restart".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            if let Some(kind) = resource_kind.as_deref() {
                argv.push(kind.to_owned());
            }
            if let Some(name) = resource_name.as_deref() {
                push_positional_name(&mut argv, name);
            }
        }
        KubectlCommandKind::Delete => {
            argv.push("delete".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            push_eq_flag(&mut argv, "--selector", spec.label_selector.as_deref());
            if spec.force {
                argv.push("--grace-period=0".to_owned());
                argv.push("--force".to_owned());
            }
            if let Some(kind) = resource_kind.as_deref() {
                argv.push(kind.to_owned());
            }
            if let Some(name) = resource_name.as_deref() {
                push_positional_name(&mut argv, name);
            }
        }
        KubectlCommandKind::Diff => {
            argv.push("diff".to_owned());
            push_eq_flag(&mut argv, "--context", spec.context_name.as_deref());
            push_eq_flag(&mut argv, "--namespace", spec.namespace.as_deref());
            push_impersonation_flags(&mut argv, spec.impersonation.as_ref());
            let file = clean_opt(spec.diff_file.as_deref()).unwrap_or_else(|| "-".to_owned());
            argv.push(format!("-f={file}"));
        }
    }

    argv
}

/// Renders a single copy-safe POSIX shell string from [`build_kubectl_argv`].
#[must_use]
pub fn format_kubectl_command(spec: &KubectlCommandSpec) -> String {
    build_kubectl_argv(spec)
        .into_iter()
        .map(|arg| shell_quote_if_needed(&arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Builds a copy-safe `kubectl` command string targeting an existing [`ObjectKey`].
///
/// For `Secret` diff requests, sets `diff_file` to `<REDACTED_SECRET>` so inline secret material
/// is never emitted into a clipboard command string.
#[must_use]
pub fn build_kubectl_command_for_object(
    kind: KubectlCommandKind,
    key: &ObjectKey,
    context_name: Option<&str>,
    impersonation: Option<&ImpersonationSpec>,
) -> String {
    let is_secret = key.kind.kind.eq_ignore_ascii_case("secret");
    let diff_file = if kind == KubectlCommandKind::Diff && is_secret {
        Some("<REDACTED_SECRET>".to_owned())
    } else {
        None
    };
    let spec = KubectlCommandSpec {
        kind,
        context_name: context_name.map(str::to_owned),
        resource_kind: Some(key.kind.kind.to_ascii_lowercase()),
        resource_name: Some(key.name.clone()),
        namespace: if key.kind.namespaced {
            key.namespace.clone()
        } else {
            None
        },
        diff_file,
        impersonation: impersonation.cloned(),
        ..KubectlCommandSpec::default()
    };
    format_kubectl_command(&spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};
    use std::collections::BTreeMap;

    #[test]
    fn shell_quote_posix_escapes_and_strips_control_chars() {
        assert_eq!(shell_quote_posix("simple"), "'simple'");
        assert_eq!(shell_quote_posix("it's here"), "'it'\\''s here'");
        assert_eq!(shell_quote_posix("a\nb\rc\0d\x1b[31me"), "'abcd[31me'");
        assert_eq!(shell_quote_posix("$(rm -rf /)"), "'$(rm -rf /)'");
    }

    #[test]
    fn shell_quote_if_needed_handles_bare_empty_and_special() {
        assert_eq!(shell_quote_if_needed(""), "''");
        assert_eq!(
            shell_quote_if_needed("--context=prod-us_1.2/a:b@c+d,e"),
            "--context=prod-us_1.2/a:b@c+d,e"
        );
        assert_eq!(shell_quote_if_needed("my pod"), "'my pod'");
        assert_eq!(shell_quote_if_needed("~/.kube/config"), "'~/.kube/config'");
        assert_eq!(shell_quote_if_needed("a;id\n"), "'a;id'");
    }

    #[test]
    fn format_chmod_600_command_tilde_spaces_and_leading_dash() {
        assert_eq!(
            format_chmod_600_command("/home/alice/.kube/config", Some("~/.kube/config")),
            "chmod 600 ~/.kube/config"
        );
        assert_eq!(
            format_chmod_600_command("/home/alice/.kube/my config", Some("~/.kube/my config")),
            "chmod 600 '/home/alice/.kube/my config'"
        );
        assert_eq!(
            format_chmod_600_command("/home/alice/.kube/o'hare", Some("~/.kube/o'hare")),
            "chmod 600 '/home/alice/.kube/o'\\''hare'"
        );
        assert_eq!(
            format_chmod_600_command("-weird/config", None),
            "chmod 600 -- '-weird/config'"
        );
        assert_eq!(
            format_chmod_600_command("/tmp/a\nb", Some("~/.kube/bad\nname")),
            "chmod 600 '/tmp/ab'"
        );
    }

    #[test]
    fn format_chmod_600_command_many_joins_and_guards_flags() {
        assert_eq!(format_chmod_600_command_many([]), None);
        assert_eq!(
            format_chmod_600_command_many([("/home/alice/.kube/config", Some("~/.kube/config"))]),
            Some("chmod 600 ~/.kube/config".to_owned())
        );
        assert_eq!(
            format_chmod_600_command_many([
                ("/home/alice/.kube/a.yaml", Some("~/.kube/a.yaml")),
                ("/home/alice/.kube/b.yaml", Some("~/.kube/b.yaml")),
            ]),
            Some("chmod 600 ~/.kube/a.yaml ~/.kube/b.yaml".to_owned())
        );
        assert_eq!(
            format_chmod_600_command_many([
                ("/home/alice/.kube/a.yaml", Some("~/.kube/a.yaml")),
                ("/home/alice/.kube/my cluster", Some("~/.kube/my cluster")),
                ("-weird/config", None),
            ]),
            Some(
                "chmod 600 -- ~/.kube/a.yaml '/home/alice/.kube/my cluster' '-weird/config'"
                    .to_owned()
            )
        );
    }

    #[test]
    fn build_kubectl_argv_eq_flags_injection_defense_and_impersonation() {
        let mut extra = BTreeMap::new();
        extra.insert("team".to_owned(), vec!["payments".to_owned()]);
        let imp = ImpersonationSpec {
            user: "alice@corp.com".to_owned(),
            groups: vec!["sre".to_owned(), "dev team".to_owned()],
            uid: Some("u-123".to_owned()),
            extra,
            allow_mutations: false,
        };

        let spec = KubectlCommandSpec {
            kind: KubectlCommandKind::Get,
            context_name: Some("prod\nctx".to_owned()),
            resource_kind: Some("pod".to_owned()),
            resource_name: Some("-evil-pod".to_owned()),
            namespace: Some("--all-namespaces".to_owned()),
            label_selector: Some("app=web".to_owned()),
            output_format: Some("yaml".to_owned()),
            impersonation: Some(imp.clone()),
            ..KubectlCommandSpec::default()
        };

        let argv = build_kubectl_argv(&spec);
        assert_eq!(
            argv,
            vec![
                "kubectl",
                "get",
                "--context=prodctx",
                "--namespace=--all-namespaces",
                "--as=alice@corp.com",
                "--as-group=sre",
                "--as-group=dev team",
                "--as-uid=u-123",
                "--selector=app=web",
                "-o=yaml",
                "pod",
                "--",
                "-evil-pod",
            ]
        );
        assert!(argv.iter().all(|a| !a.contains("extra")));

        let formatted = format_kubectl_command(&spec);
        assert!(formatted.contains("'--as-group=dev team'"));
        assert!(formatted.contains("-- -evil-pod"));

        let exec_spec = KubectlCommandSpec {
            kind: KubectlCommandKind::Exec,
            resource_name: Some("-pod".to_owned()),
            namespace: Some("default".to_owned()),
            container: Some("app".to_owned()),
            exec_command: Some(vec!["sh".to_owned(), "-c".to_owned(), "id\n".to_owned()]),
            impersonation: Some(imp),
            ..KubectlCommandSpec::default()
        };
        assert_eq!(
            build_kubectl_argv(&exec_spec),
            vec![
                "kubectl",
                "exec",
                "-it",
                "--namespace=default",
                "--as=alice@corp.com",
                "--as-group=sre",
                "--as-group=dev team",
                "--as-uid=u-123",
                "--container=app",
                "--",
                "-pod",
                "--",
                "sh",
                "-c",
                "id",
            ]
        );
    }

    #[test]
    fn build_kubectl_command_for_object_variants_and_secret_diff() {
        let cid = ClusterId::from("staging");
        let secret_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("payments".to_owned()),
            name: "db-creds".to_owned(),
            uid: ResourceUid::from("u1"),
        };
        let diff_cmd = build_kubectl_command_for_object(
            KubectlCommandKind::Diff,
            &secret_key,
            Some("stg"),
            None,
        );
        assert_eq!(
            diff_cmd,
            "kubectl diff --context=stg --namespace=payments '-f=<REDACTED_SECRET>'"
        );

        let logs_spec = KubectlCommandSpec {
            kind: KubectlCommandKind::Logs,
            resource_kind: Some("pods".to_owned()),
            resource_name: Some("web-0".to_owned()),
            namespace: Some("default".to_owned()),
            container: Some("nginx".to_owned()),
            follow: true,
            previous: true,
            tail_lines: Some(200),
            ..KubectlCommandSpec::default()
        };
        assert_eq!(
            format_kubectl_command(&logs_spec),
            "kubectl logs --namespace=default --container=nginx -f -p --tail=200 web-0"
        );

        let pf_spec = KubectlCommandSpec {
            kind: KubectlCommandKind::PortForward,
            resource_kind: Some("svc".to_owned()),
            resource_name: Some("api".to_owned()),
            namespace: Some("default".to_owned()),
            local_port: Some(8080),
            remote_port: Some(80),
            ..KubectlCommandSpec::default()
        };
        assert_eq!(
            format_kubectl_command(&pf_spec),
            "kubectl port-forward --namespace=default svc/api 8080:80"
        );

        let scale_spec = KubectlCommandSpec {
            kind: KubectlCommandKind::Scale,
            resource_kind: Some("deployment".to_owned()),
            resource_name: Some("web".to_owned()),
            replicas: Some(5),
            ..KubectlCommandSpec::default()
        };
        assert_eq!(
            format_kubectl_command(&scale_spec),
            "kubectl scale --replicas=5 deployment web"
        );

        let del_spec = KubectlCommandSpec {
            kind: KubectlCommandKind::Delete,
            resource_kind: Some("pod".to_owned()),
            resource_name: Some("stuck".to_owned()),
            force: true,
            ..KubectlCommandSpec::default()
        };
        assert_eq!(
            format_kubectl_command(&del_spec),
            "kubectl delete --grace-period=0 --force pod stuck"
        );
    }
}
