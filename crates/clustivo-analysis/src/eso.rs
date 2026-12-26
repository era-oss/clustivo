//! Pure-Rust External Secrets Operator (ESO) analysis engine covering all 6 resource families
//! (`ExternalSecret`, `SecretStore`, `ClusterSecretStore`, `ClusterExternalSecret`, `PushSecret`,
//! and `generators.external-secrets.io/*`).
//!
//! Strictly redacts secret values, tokens, passwords, and webhook headers from all summaries
//! and diagnostic messages. Zero I/O, zero `tokio`, zero external crates beyond
//! `clustivo-types` and `serde_json`.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterId, ClusterSnapshot, EsoClusterExternalSecretRow, EsoDashboardReport,
    EsoExternalSecretRow, EsoGeneratorSummary, EsoKpis, EsoPushSecretRow, EsoStoreSummary,
    HealthLevel, NamespaceScope, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use serde_json::Value;

use crate::helpers::{json_at, json_str, pluralize_k8s_kind};

/// Analyzes External Secrets Operator resources from a [`ClusterSnapshot`].
#[must_use]
pub fn analyze_external_secrets(
    snapshot: &ClusterSnapshot,
    ns_scope: &NamespaceScope,
) -> EsoDashboardReport {
    let mut external_secrets = Vec::new();
    let mut secret_stores = Vec::new();
    let mut cluster_secret_stores = Vec::new();
    let mut cluster_external_secrets = Vec::new();
    let mut push_secrets = Vec::new();
    let mut generators = Vec::new();
    let mut eso_api_version: Option<String> = None;

    for kind_ref in &snapshot.discovered_kinds {
        if kind_ref.group.eq_ignore_ascii_case("external-secrets.io")
            && kind_ref.kind == "ExternalSecret"
            && eso_api_version.is_none()
        {
            eso_api_version = Some(kind_ref.version.clone());
        }
    }

    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            let Some(json) = rec.summary_json.as_deref() else {
                continue;
            };
            let g = rec.key.kind.group.to_ascii_lowercase();
            let k = rec.key.kind.kind.as_str();
            if g == "external-secrets.io" {
                if k == "ExternalSecret" && eso_api_version.is_none() {
                    eso_api_version = Some(rec.key.kind.version.clone());
                }
                match k {
                    "ExternalSecret" => external_secrets.push(json),
                    "SecretStore" => secret_stores.push(json),
                    "ClusterSecretStore" => cluster_secret_stores.push(json),
                    "ClusterExternalSecret" => cluster_external_secrets.push(json),
                    "PushSecret" => push_secrets.push(json),
                    _ => {}
                }
            } else if g == "generators.external-secrets.io" {
                generators.push(json);
            }
        }
    }

    let namespace = match ns_scope {
        NamespaceScope::Named(n) => Some(n.as_str()),
        NamespaceScope::All | NamespaceScope::Multiple(_) => None,
    };
    let extra_ns_filter = if matches!(ns_scope, NamespaceScope::Multiple(_)) {
        Some(ns_scope)
    } else {
        None
    };

    analyze_external_secrets_impl(
        &snapshot.cluster_id,
        namespace,
        eso_api_version,
        &external_secrets,
        &secret_stores,
        &cluster_secret_stores,
        &cluster_external_secrets,
        &push_secrets,
        &generators,
        extra_ns_filter,
        snapshot.captured_at_epoch_ms,
    )
}

/// Analyzes External Secrets Operator resources directly from raw Kubernetes JSON lists.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn analyze_external_secrets_raw(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    eso_api_version: Option<String>,
    external_secrets: &[Value],
    secret_stores: &[Value],
    cluster_secret_stores: &[Value],
    cluster_external_secrets: &[Value],
    push_secrets: &[Value],
    generators: &[Value],
) -> EsoDashboardReport {
    let es_refs: Vec<&Value> = external_secrets.iter().collect();
    let ss_refs: Vec<&Value> = secret_stores.iter().collect();
    let css_refs: Vec<&Value> = cluster_secret_stores.iter().collect();
    let ces_refs: Vec<&Value> = cluster_external_secrets.iter().collect();
    let ps_refs: Vec<&Value> = push_secrets.iter().collect();
    let gen_refs: Vec<&Value> = generators.iter().collect();
    analyze_external_secrets_impl(
        cluster_id,
        namespace,
        eso_api_version,
        &es_refs,
        &ss_refs,
        &css_refs,
        &ces_refs,
        &ps_refs,
        &gen_refs,
        None,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_external_secrets_impl(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    eso_api_version: Option<String>,
    external_secrets: &[&Value],
    secret_stores: &[&Value],
    cluster_secret_stores: &[&Value],
    cluster_external_secrets: &[&Value],
    push_secrets: &[&Value],
    generators: &[&Value],
    extra_ns_filter: Option<&NamespaceScope>,
    now_epoch_ms: i64,
) -> EsoDashboardReport {
    let matches_ns = |ns: Option<&str>| -> bool {
        if let Some(target) = namespace
            && ns != Some(target)
        {
            return false;
        }
        if let Some(scope) = extra_ns_filter {
            return scope.matches(ns);
        }
        true
    };

    let effective_version = eso_api_version.clone().or_else(|| {
        external_secrets
            .iter()
            .chain(secret_stores.iter())
            .chain(cluster_secret_stores.iter())
            .find_map(|obj| {
                json_str(obj, &["apiVersion"])
                    .and_then(|av| av.split_once('/').map(|(_, v)| v.to_owned()))
            })
    });
    let ver_str = effective_version.as_deref().unwrap_or("v1");

    // Count store consumers across ALL ExternalSecrets, ClusterExternalSecrets, and PushSecrets.
    let mut cluster_store_consumers: BTreeMap<String, usize> = BTreeMap::new();
    let mut ns_store_consumers: BTreeMap<(String, String), usize> = BTreeMap::new();

    for &es in external_secrets {
        let es_ns = json_str(es, &["metadata", "namespace"]).unwrap_or("default");
        let store_name = json_str(es, &["spec", "secretStoreRef", "name"]).unwrap_or("");
        if store_name.is_empty() {
            continue;
        }
        let store_kind = json_str(es, &["spec", "secretStoreRef", "kind"]).unwrap_or("SecretStore");
        if store_kind.eq_ignore_ascii_case("ClusterSecretStore") {
            *cluster_store_consumers
                .entry(store_name.to_owned())
                .or_insert(0) += 1;
        } else {
            *ns_store_consumers
                .entry((es_ns.to_owned(), store_name.to_owned()))
                .or_insert(0) += 1;
        }
    }

    for &ces in cluster_external_secrets {
        let store_name = json_str(
            ces,
            &["spec", "externalSecretSpec", "secretStoreRef", "name"],
        )
        .unwrap_or("");
        if store_name.is_empty() {
            continue;
        }
        let store_kind = json_str(
            ces,
            &["spec", "externalSecretSpec", "secretStoreRef", "kind"],
        )
        .unwrap_or("ClusterSecretStore");
        if store_kind.eq_ignore_ascii_case("ClusterSecretStore") {
            *cluster_store_consumers
                .entry(store_name.to_owned())
                .or_insert(0) += 1;
        } else {
            let ns = json_str(ces, &["metadata", "namespace"]).unwrap_or("default");
            *ns_store_consumers
                .entry((ns.to_owned(), store_name.to_owned()))
                .or_insert(0) += 1;
        }
    }

    for &ps in push_secrets {
        let ps_ns = json_str(ps, &["metadata", "namespace"]).unwrap_or("default");
        if let Some(refs) = json_at(ps, &["spec", "secretStoreRefs"]).and_then(Value::as_array) {
            for r in refs {
                let sname = r.get("name").and_then(Value::as_str).unwrap_or("");
                if sname.is_empty() {
                    continue;
                }
                let skind = r
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("SecretStore");
                if skind.eq_ignore_ascii_case("ClusterSecretStore") {
                    *cluster_store_consumers.entry(sname.to_owned()).or_insert(0) += 1;
                } else {
                    *ns_store_consumers
                        .entry((ps_ns.to_owned(), sname.to_owned()))
                        .or_insert(0) += 1;
                }
            }
        }
    }

    // Parse ExternalSecrets
    let mut es_rows = Vec::new();
    let mut es_synced = 0usize;
    let mut es_error = 0usize;
    let mut es_pending = 0usize;

    for &es in external_secrets {
        let ns = json_str(es, &["metadata", "namespace"]).unwrap_or("default");
        if !matches_ns(Some(ns)) {
            continue;
        }
        let name = json_str(es, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(es, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(es, ver_str);
        let store_name = json_str(es, &["spec", "secretStoreRef", "name"])
            .unwrap_or("")
            .to_owned();
        let store_kind = json_str(es, &["spec", "secretStoreRef", "kind"])
            .unwrap_or("SecretStore")
            .to_owned();
        let target_secret_name = json_str(es, &["spec", "target", "name"])
            .filter(|s| !s.is_empty())
            .unwrap_or(&name)
            .to_owned();
        let refresh_interval = json_str(es, &["spec", "refreshInterval"]).map(str::to_owned);
        let last_sync_time = json_str(es, &["status", "refreshTime"]).map(str::to_owned);

        let ready_cond = find_condition(es, "Ready");
        let (mut status, mut health) = match ready_cond.and_then(|(s, _, _)| s) {
            Some("True") => ("Synced".to_owned(), HealthLevel::Healthy),
            Some("False") => ("SyncError".to_owned(), HealthLevel::Error),
            _ => ("Pending".to_owned(), HealthLevel::Pending),
        };
        let reason = ready_cond.and_then(|(_, r, _)| r).map(redact_message);
        let mut message = ready_cond.and_then(|(_, _, m)| m).map(redact_message);

        if is_rate_limit_signal(reason.as_deref(), message.as_deref()) {
            if health == HealthLevel::Pending || health == HealthLevel::Healthy {
                health = HealthLevel::Warning;
            }
            message = Some(match message {
                Some(m) => format!("{m} [rate-limited]"),
                None => "[rate-limited]".to_owned(),
            });
        }
        if let Some(stale_note) = stale_sync_note(
            last_sync_time.as_deref(),
            refresh_interval.as_deref(),
            now_epoch_ms,
        ) {
            if health == HealthLevel::Healthy {
                health = HealthLevel::Warning;
                status = "Stale".to_owned();
            }
            message = Some(match message {
                Some(m) => format!("{m} [{stale_note}]"),
                None => format!("[{stale_note}]"),
            });
        }
        match health {
            HealthLevel::Healthy => es_synced += 1,
            HealthLevel::Error => es_error += 1,
            HealthLevel::Warning | HealthLevel::Pending | HealthLevel::Unknown => es_pending += 1,
        }

        es_rows.push(EsoExternalSecretRow {
            key: make_eso_key(
                cluster_id,
                "external-secrets.io",
                &version,
                "ExternalSecret",
                "externalsecrets",
                true,
                Some(ns.to_owned()),
                &name,
                uid,
            ),
            namespace: ns.to_owned(),
            name,
            store_name,
            store_kind,
            target_secret_name,
            refresh_interval,
            status,
            reason,
            message,
            last_sync_time,
            health,
        });
    }
    es_rows.sort_by(|a, b| {
        health_rank(b.health)
            .cmp(&health_rank(a.health))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Parse SecretStores and ClusterSecretStores
    let mut stores = Vec::new();
    let mut stores_valid = 0usize;
    let mut stores_invalid = 0usize;

    for &ss in secret_stores {
        let ns = json_str(ss, &["metadata", "namespace"]).unwrap_or("default");
        if !matches_ns(Some(ns)) {
            continue;
        }
        let name = json_str(ss, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(ss, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(ss, ver_str);
        let (provider, auth_method) = extract_provider_and_auth(ss);
        let (connectivity_status, message, health) = extract_store_connectivity(ss);
        match health {
            HealthLevel::Healthy => stores_valid += 1,
            HealthLevel::Error => stores_invalid += 1,
            _ => {}
        }
        let consumer_count = ns_store_consumers
            .get(&(ns.to_owned(), name.clone()))
            .copied()
            .unwrap_or(0);

        stores.push(EsoStoreSummary {
            key: make_eso_key(
                cluster_id,
                "external-secrets.io",
                &version,
                "SecretStore",
                "secretstores",
                true,
                Some(ns.to_owned()),
                &name,
                uid,
            ),
            name,
            namespace: Some(ns.to_owned()),
            is_cluster_scope: false,
            provider,
            auth_method,
            connectivity_status,
            message,
            consumer_count,
            health,
        });
    }

    for &css in cluster_secret_stores {
        let name = json_str(css, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(css, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(css, ver_str);
        let (provider, auth_method) = extract_provider_and_auth(css);
        let (connectivity_status, message, health) = extract_store_connectivity(css);
        match health {
            HealthLevel::Healthy => stores_valid += 1,
            HealthLevel::Error => stores_invalid += 1,
            _ => {}
        }
        let consumer_count = cluster_store_consumers.get(&name).copied().unwrap_or(0);

        stores.push(EsoStoreSummary {
            key: make_eso_key(
                cluster_id,
                "external-secrets.io",
                &version,
                "ClusterSecretStore",
                "clustersecretstores",
                false,
                None,
                &name,
                uid,
            ),
            name,
            namespace: None,
            is_cluster_scope: true,
            provider,
            auth_method,
            connectivity_status,
            message,
            consumer_count,
            health,
        });
    }
    stores.sort_by(|a, b| {
        health_rank(b.health)
            .cmp(&health_rank(a.health))
            .then_with(|| b.is_cluster_scope.cmp(&a.is_cluster_scope))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Parse ClusterExternalSecrets
    let mut ces_rows = Vec::new();
    let mut ces_ready = 0usize;
    let mut ces_error = 0usize;

    for &ces in cluster_external_secrets {
        let name = json_str(ces, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(ces, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(ces, ver_str);
        let external_secret_name = json_str(ces, &["spec", "externalSecretName"])
            .filter(|s| !s.is_empty())
            .unwrap_or(&name)
            .to_owned();
        let provisioned_namespaces = json_at(ces, &["status", "provisionedNamespaces"])
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let failed_namespaces = json_at(ces, &["status", "failedNamespaces"])
            .and_then(Value::as_array)
            .map_or(0, Vec::len);

        let ready_cond = find_condition(ces, "Ready");
        let (status, health) = if matches!(ready_cond.and_then(|(s, _, _)| s), Some("False"))
            || failed_namespaces > 0
        {
            ces_error += 1;
            ("Error".to_owned(), HealthLevel::Error)
        } else if matches!(ready_cond.and_then(|(s, _, _)| s), Some("True")) {
            ces_ready += 1;
            ("Ready".to_owned(), HealthLevel::Healthy)
        } else {
            ("Pending".to_owned(), HealthLevel::Pending)
        };
        let message = ready_cond.and_then(|(_, _, m)| m).map(redact_message);

        ces_rows.push(EsoClusterExternalSecretRow {
            key: make_eso_key(
                cluster_id,
                "external-secrets.io",
                &version,
                "ClusterExternalSecret",
                "clusterexternalsecrets",
                false,
                None,
                &name,
                uid,
            ),
            name,
            external_secret_name,
            provisioned_namespaces,
            failed_namespaces,
            status,
            message,
            health,
        });
    }
    ces_rows.sort_by(|a, b| {
        health_rank(b.health)
            .cmp(&health_rank(a.health))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Parse PushSecrets
    let mut ps_rows = Vec::new();
    let mut ps_synced = 0usize;
    let mut ps_error = 0usize;

    for &ps in push_secrets {
        let ns = json_str(ps, &["metadata", "namespace"]).unwrap_or("default");
        if !matches_ns(Some(ns)) {
            continue;
        }
        let name = json_str(ps, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(ps, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(ps, "v1alpha1");
        let secret_source_name = json_str(ps, &["spec", "selector", "secret", "name"])
            .unwrap_or("")
            .to_owned();
        let mut store_names = BTreeSet::new();
        if let Some(refs) = json_at(ps, &["spec", "secretStoreRefs"]).and_then(Value::as_array) {
            for r in refs {
                if let Some(sn) = r.get("name").and_then(Value::as_str)
                    && !sn.is_empty()
                {
                    store_names.insert(sn.to_owned());
                }
            }
        }
        let ready_cond = find_condition(ps, "Ready");
        let (status, health) = match ready_cond.and_then(|(s, _, _)| s) {
            Some("True") => {
                ps_synced += 1;
                ("Synced".to_owned(), HealthLevel::Healthy)
            }
            Some("False") => {
                ps_error += 1;
                ("SyncError".to_owned(), HealthLevel::Error)
            }
            _ => ("Pending".to_owned(), HealthLevel::Pending),
        };
        let message = ready_cond.and_then(|(_, _, m)| m).map(redact_message);

        ps_rows.push(EsoPushSecretRow {
            key: make_eso_key(
                cluster_id,
                "external-secrets.io",
                &version,
                "PushSecret",
                "pushsecrets",
                true,
                Some(ns.to_owned()),
                &name,
                uid,
            ),
            namespace: ns.to_owned(),
            name,
            secret_source_name,
            store_names: store_names.into_iter().collect(),
            status,
            message,
            health,
        });
    }
    ps_rows.sort_by(|a, b| {
        health_rank(b.health)
            .cmp(&health_rank(a.health))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Parse Generators (with strict secret redaction)
    let mut gen_rows = Vec::new();
    for &g in generators {
        let ns = json_str(g, &["metadata", "namespace"]).unwrap_or("default");
        if !matches_ns(Some(ns)) {
            continue;
        }
        let name = json_str(g, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(g, &["metadata", "uid"]).unwrap_or("");
        let kind = json_str(g, &["kind"]).unwrap_or("Generator").to_owned();
        let api_version = json_str(g, &["apiVersion"])
            .unwrap_or("generators.external-secrets.io/v1alpha1")
            .to_owned();
        let version = api_version
            .split_once('/')
            .map_or("v1alpha1", |(_, v)| v)
            .to_owned();
        let summary = summarize_generator_redacted(&kind, g);
        let ready_cond = find_condition(g, "Ready");
        let health = match ready_cond.and_then(|(s, _, _)| s) {
            Some("True") => HealthLevel::Healthy,
            Some("False") => HealthLevel::Error,
            _ => HealthLevel::Unknown,
        };

        gen_rows.push(EsoGeneratorSummary {
            key: make_eso_key(
                cluster_id,
                "generators.external-secrets.io",
                &version,
                &kind,
                &pluralize_k8s_kind(&kind),
                true,
                Some(ns.to_owned()),
                &name,
                uid,
            ),
            kind,
            api_version,
            namespace: ns.to_owned(),
            name,
            summary,
            health,
        });
    }
    gen_rows.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    let kpis = EsoKpis {
        external_secrets_synced: es_synced,
        external_secrets_error: es_error,
        external_secrets_pending: es_pending,
        external_secrets_total: es_rows.len(),
        stores_valid,
        stores_invalid,
        stores_total: stores.len(),
        cluster_external_secrets_ready: ces_ready,
        cluster_external_secrets_error: ces_error,
        cluster_external_secrets_total: ces_rows.len(),
        push_secrets_synced: ps_synced,
        push_secrets_error: ps_error,
        push_secrets_total: ps_rows.len(),
        generators_total: gen_rows.len(),
    };

    EsoDashboardReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        eso_api_version: effective_version,
        kpis,
        external_secrets: es_rows,
        stores,
        cluster_external_secrets: ces_rows,
        push_secrets: ps_rows,
        generators: gen_rows,
    }
}

fn extract_provider_and_auth(store: &Value) -> (String, Option<String>) {
    let Some(provider_obj) = json_at(store, &["spec", "provider"]).and_then(Value::as_object)
    else {
        return ("unknown".to_owned(), None);
    };
    let Some((provider_key, provider_cfg)) = provider_obj.iter().next() else {
        return ("unknown".to_owned(), None);
    };

    let provider_label = if provider_key == "aws" {
        match provider_cfg.get("service").and_then(Value::as_str) {
            Some(svc) => format!("aws.{}", svc.to_ascii_lowercase()),
            None => "aws".to_owned(),
        }
    } else {
        provider_key.clone()
    };

    let auth_method = match provider_key.as_str() {
        "aws" => {
            if json_at(provider_cfg, &["auth", "jwt"]).is_some() {
                Some("jwt".to_owned())
            } else if json_at(provider_cfg, &["auth", "secretRef"]).is_some() {
                Some("secretRef".to_owned())
            } else {
                Some("iam".to_owned())
            }
        }
        "vault" => json_at(provider_cfg, &["auth"])
            .and_then(Value::as_object)
            .and_then(|m| m.keys().next().cloned()),
        "gcpsm" => {
            if json_at(provider_cfg, &["auth", "workloadIdentity"]).is_some() {
                Some("workloadIdentity".to_owned())
            } else if json_at(provider_cfg, &["auth", "secretRef"]).is_some() {
                Some("secretRef".to_owned())
            } else {
                None
            }
        }
        "azurekv" => provider_cfg
            .get("authType")
            .and_then(Value::as_str)
            .map(str::to_owned),
        "kubernetes" => json_at(provider_cfg, &["auth"])
            .and_then(Value::as_object)
            .and_then(|m| m.keys().next().cloned()),
        "fake" => Some("static (redacted)".to_owned()),
        _ => json_at(provider_cfg, &["auth"])
            .and_then(Value::as_object)
            .and_then(|m| m.keys().next().cloned()),
    };

    (provider_label, auth_method)
}

fn extract_store_connectivity(store: &Value) -> (String, Option<String>, HealthLevel) {
    match find_condition(store, "Ready") {
        Some((Some("True"), _, msg)) => (
            "Valid".to_owned(),
            msg.map(redact_message),
            HealthLevel::Healthy,
        ),
        Some((Some("False"), _, msg)) => (
            "InvalidProviderConfig".to_owned(),
            msg.map(redact_message),
            HealthLevel::Error,
        ),
        _ => ("Unknown".to_owned(), None, HealthLevel::Unknown),
    }
}

/// Produces a strictly redacted summary for any `generators.external-secrets.io/*` resource.
///
/// Never exposes secret values from `Fake` generator `spec.data` or header values/tokens
/// from `Webhook` generators.
fn summarize_generator_redacted(kind: &str, generator: &Value) -> String {
    match kind {
        "Fake" => {
            let key_count = json_at(generator, &["spec", "data"])
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            format!("Fake generator ({key_count} keys, values redacted)")
        }
        "Webhook" => {
            let method = json_str(generator, &["spec", "method"]).unwrap_or("GET");
            let header_count = json_at(generator, &["spec", "headers"])
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            let url_host = json_str(generator, &["spec", "url"])
                .map(redact_url_host)
                .unwrap_or_else(|| "<redacted>".to_owned());
            if header_count > 0 {
                format!("Webhook ({method} {url_host}, {header_count} headers redacted)")
            } else {
                format!("Webhook ({method} {url_host})")
            }
        }
        "Password" => {
            let length = json_at(generator, &["spec", "length"])
                .and_then(Value::as_u64)
                .unwrap_or(32);
            let digits = json_at(generator, &["spec", "digits"]).and_then(Value::as_u64);
            match digits {
                Some(d) => format!("Password generator (length={length}, digits={d})"),
                None => format!("Password generator (length={length})"),
            }
        }
        "ECRAuthorizationToken" => {
            let region = json_str(generator, &["spec", "region"]).unwrap_or("default");
            format!("ECR auth token (region={region})")
        }
        "VaultDynamicSecret" => {
            let path = json_str(generator, &["spec", "path"]).unwrap_or("<unset>");
            format!("Vault dynamic secret (path={path})")
        }
        "GCRAccessToken" => {
            let project = json_str(generator, &["spec", "projectID"]).unwrap_or("<unset>");
            format!("GCR access token (project={project})")
        }
        "ACRAccessToken" => {
            let registry = json_str(generator, &["spec", "registry"]).unwrap_or("<unset>");
            format!("ACR access token (registry={registry})")
        }
        "STSSessionToken" => {
            let region = json_str(generator, &["spec", "region"]).unwrap_or("default");
            format!("AWS STS session token (region={region})")
        }
        "UUID" => "UUID generator".to_owned(),
        _ => format!("{kind} generator (config redacted)"),
    }
}

fn redact_url_host(url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    if let Some((scheme, rest)) = without_query.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let host = authority.rsplit('@').next().unwrap_or(authority);
        format!("{scheme}://{host}")
    } else {
        "<redacted>".to_owned()
    }
}

/// Redacts common credential patterns inside store/secret diagnostic messages.
fn redact_message(raw: &str) -> String {
    let mut parts = Vec::new();
    let mut redact_next = false;

    for token in raw.split_whitespace() {
        if redact_next {
            parts.push("[REDACTED]".to_owned());
            redact_next = false;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" {
            parts.push(token.to_owned());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = token.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("token")
                || kl.contains("password")
                || kl.contains("secret")
                || kl.contains("apikey")
                || kl.contains("api_key")
                || kl.contains("authorization")
                || kl.contains("credential")
                || kl.contains("x-api-key")
            {
                parts.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        if let Some((k, _)) = token.split_once(':') {
            let kl = k.to_ascii_lowercase();
            if kl == "authorization"
                || kl == "x-api-key"
                || kl == "x-auth-token"
                || kl == "password"
                || kl == "secret"
            {
                parts.push(format!("{k}:[REDACTED]"));
                continue;
            }
        }
        parts.push(token.to_owned());
    }

    parts.join(" ")
}

fn find_condition<'a>(
    obj: &'a Value,
    cond_type: &str,
) -> Option<(Option<&'a str>, Option<&'a str>, Option<&'a str>)> {
    let arr = json_at(obj, &["status", "conditions"])?.as_array()?;
    for c in arr {
        if c.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case(cond_type))
        {
            return Some((
                c.get("status").and_then(Value::as_str),
                c.get("reason").and_then(Value::as_str),
                c.get("message").and_then(Value::as_str),
            ));
        }
    }
    None
}

fn api_version_part(obj: &Value, default_version: &str) -> String {
    json_str(obj, &["apiVersion"])
        .and_then(|av| av.split_once('/').map(|(_, v)| v.to_owned()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_version.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn make_eso_key(
    cluster_id: &ClusterId,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
    namespace: Option<String>,
    name: &str,
    uid: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace,
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

fn health_rank(health: HealthLevel) -> u8 {
    match health {
        HealthLevel::Error => 4,
        HealthLevel::Warning => 3,
        HealthLevel::Pending => 2,
        HealthLevel::Unknown => 1,
        HealthLevel::Healthy => 0,
    }
}

fn is_rate_limit_signal(reason: Option<&str>, message: Option<&str>) -> bool {
    let check = |s: &str| {
        let lower = s.to_ascii_lowercase();
        lower.contains("429")
            || lower.contains("rate limit")
            || lower.contains("ratelimit")
            || lower.contains("throttl")
            || lower.contains("too many requests")
            || lower.contains("quota exceeded")
    };
    reason.is_some_and(check) || message.is_some_and(check)
}

/// Parses simple Go duration strings (`"1h"`, `"30m"`, `"15s"`, `"1h30m"`, `"2d"`) to seconds.
fn parse_refresh_interval_secs(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed.starts_with('-') {
        return None;
    }
    let mut total = 0u64;
    let mut num_buf = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
            continue;
        }
        let val: u64 = num_buf.parse().ok()?;
        num_buf.clear();
        let mult = match ch {
            'd' => 86_400u64,
            'h' => 3_600u64,
            'm' => {
                if chars.peek() == Some(&'s') {
                    chars.next();
                    // milliseconds — too small to trigger stale alerts meaningfully here
                    continue;
                }
                60u64
            }
            's' => 1u64,
            _ => return None,
        };
        total = total.saturating_add(val.saturating_mul(mult));
    }
    if !num_buf.is_empty() || total == 0 {
        return None;
    }
    Some(total)
}

fn stale_sync_note(
    last_sync_rfc3339: Option<&str>,
    refresh_interval: Option<&str>,
    now_epoch_ms: i64,
) -> Option<String> {
    if now_epoch_ms <= 0 {
        return None;
    }
    let last_ms = crate::helpers::parse_rfc3339_epoch_ms(last_sync_rfc3339?)?;
    let interval_secs = parse_refresh_interval_secs(refresh_interval?)?;
    let threshold_ms = interval_secs.saturating_mul(2_000);
    let age_ms = now_epoch_ms.checked_sub(last_ms)?;
    if age_ms <= 0 {
        return None;
    }
    let age_u64 = u64::try_from(age_ms).ok()?;
    if age_u64 > threshold_ms {
        let age_mins = age_u64 / 60_000;
        Some(format!(
            "stale sync: last synced {age_mins}m ago (> 2x {})",
            refresh_interval.unwrap_or_default()
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn eso_flags_stale_sync_and_rate_limit_errors() {
        let cluster_id = ClusterId::new("c1");
        let es_stale = json!({
            "apiVersion": "external-secrets.io/v1beta1",
            "metadata": { "namespace": "app", "name": "db-creds", "uid": "u1" },
            "spec": {
                "refreshInterval": "10m",
                "secretStoreRef": { "name": "vault", "kind": "SecretStore" }
            },
            "status": {
                "refreshTime": "2024-01-01T00:00:00Z",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "SecretSynced", "message": "Secret was synced" }]
            }
        });
        let es_rl = json!({
            "apiVersion": "external-secrets.io/v1beta1",
            "metadata": { "namespace": "app", "name": "api-key", "uid": "u2" },
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": { "name": "vault", "kind": "SecretStore" }
            },
            "status": {
                "conditions": [{ "type": "Ready", "status": "Unknown", "reason": "SyncPending", "message": "Vault returned HTTP 429 Too Many Requests" }]
            }
        });

        let now_ms = crate::helpers::parse_rfc3339_epoch_ms("2024-01-01T01:00:00Z").unwrap();
        let report = analyze_external_secrets_impl(
            &cluster_id,
            None,
            None,
            &[&es_stale, &es_rl],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            now_ms,
        );
        let stale_row = report
            .external_secrets
            .iter()
            .find(|r| r.name == "db-creds")
            .unwrap();
        assert_eq!(stale_row.status, "Stale");
        assert_eq!(stale_row.health, HealthLevel::Warning);
        assert!(stale_row.message.as_deref().unwrap().contains("stale sync"));

        let rl_row = report
            .external_secrets
            .iter()
            .find(|r| r.name == "api-key")
            .unwrap();
        assert_eq!(rl_row.health, HealthLevel::Warning);
        assert!(
            rl_row
                .message
                .as_deref()
                .unwrap()
                .contains("[rate-limited]")
        );
        assert_eq!(report.kpis.external_secrets_error, 0);
        assert_eq!(report.kpis.external_secrets_pending, 2);
    }
}
