//! Admission Webhook & `ValidatingAdmissionPolicy` fetcher (`F-05.8`).
//!
//! Fetches `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, and
//! `ValidatingAdmissionPolicy` objects from `admissionregistration.k8s.io` while gracefully
//! tolerating `403`/`404` on older clusters or restricted RBAC roles where
//! `ValidatingAdmissionPolicy` is unsupported.

use clustivo_types::AppError;
use kube::Client;
use kube::api::{Api, DynamicObject, GroupVersionKind, ListParams};
use kube::discovery::ApiResource;
use serde_json::Value;

use crate::error::map_kube_error;

/// Snapshot of admission control configurations fetched from a live Kubernetes cluster (`F-05.8`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdmissionWebhookSnapshot {
    pub mutating_webhooks: Vec<Value>,
    pub validating_webhooks: Vec<Value>,
    pub validating_admission_policies: Vec<Value>,
    /// `true` when `ValidatingAdmissionPolicy` returned `403` or `404` (e.g. Kubernetes < 1.30
    /// or RBAC without policy read permission).
    pub vap_unavailable: bool,
    /// Non-fatal warnings recorded when individual admission APIs returned `403`/`404`.
    pub warnings: Vec<String>,
}

/// Fetches all cluster-scoped `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`,
/// and `ValidatingAdmissionPolicy` resources from `admissionregistration.k8s.io` (`F-05.8`).
///
/// Older Kubernetes clusters (or RBAC-restricted identities) that return `403`/`404` for
/// `ValidatingAdmissionPolicy` are handled gracefully: `v1` falls back to `v1beta1` on `404`,
/// and if both are unavailable/forbidden, `vap_unavailable` is set to `true` without failing
/// the overall snapshot. Authentication (`401`) and transport errors always propagate.
pub async fn fetch_admission_webhooks(
    client: &Client,
) -> Result<AdmissionWebhookSnapshot, AppError> {
    let mut snapshot = AdmissionWebhookSnapshot::default();

    let (mutating, mutating_warn) = list_admission_resource(
        client,
        "v1",
        "MutatingWebhookConfiguration",
        "mutatingwebhookconfigurations",
    )
    .await?;
    snapshot.mutating_webhooks = mutating;
    if let Some(w) = mutating_warn {
        snapshot.warnings.push(w);
    }

    let (validating, validating_warn) = list_admission_resource(
        client,
        "v1",
        "ValidatingWebhookConfiguration",
        "validatingwebhookconfigurations",
    )
    .await?;
    snapshot.validating_webhooks = validating;
    if let Some(w) = validating_warn {
        snapshot.warnings.push(w);
    }

    match list_admission_resource_strict_404(
        client,
        "v1",
        "ValidatingAdmissionPolicy",
        "validatingadmissionpolicies",
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.validating_admission_policies = items;
        }
        ResourceListOutcome::Forbidden(msg) => {
            snapshot.vap_unavailable = true;
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            // Fall back to `v1beta1` for Kubernetes 1.28–1.29 clusters.
            match list_admission_resource_strict_404(
                client,
                "v1beta1",
                "ValidatingAdmissionPolicy",
                "validatingadmissionpolicies",
            )
            .await?
            {
                ResourceListOutcome::Items(items) => {
                    snapshot.validating_admission_policies = items;
                }
                ResourceListOutcome::Forbidden(msg) => {
                    snapshot.vap_unavailable = true;
                    snapshot.warnings.push(msg);
                }
                ResourceListOutcome::NotFound => {
                    snapshot.vap_unavailable = true;
                    snapshot.warnings.push(
                        "ValidatingAdmissionPolicy API (admissionregistration.k8s.io/v1, v1beta1) is not served by this cluster"
                            .to_owned(),
                    );
                }
            }
        }
    }

    Ok(snapshot)
}

enum ResourceListOutcome {
    Items(Vec<Value>),
    NotFound,
    Forbidden(String),
}

async fn list_admission_resource(
    client: &Client,
    version: &str,
    kind: &str,
    plural: &str,
) -> Result<(Vec<Value>, Option<String>), AppError> {
    match list_admission_resource_strict_404(client, version, kind, plural).await? {
        ResourceListOutcome::Items(items) => Ok((items, None)),
        ResourceListOutcome::Forbidden(msg) => Ok((Vec::new(), Some(msg))),
        ResourceListOutcome::NotFound => Ok((
            Vec::new(),
            Some(format!(
                "{kind} (admissionregistration.k8s.io/{version}) is not available on this cluster"
            )),
        )),
    }
}

async fn list_admission_resource_strict_404(
    client: &Client,
    version: &str,
    kind: &str,
    plural: &str,
) -> Result<ResourceListOutcome, AppError> {
    let gvk = GroupVersionKind::gvk("admissionregistration.k8s.io", version, kind);
    let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);

    match api.list(&ListParams::default()).await {
        Ok(list) => {
            let api_version = format!("admissionregistration.k8s.io/{version}");
            let mut items = Vec::with_capacity(list.items.len());
            for obj in list.items {
                let mut val = serde_json::to_value(&obj)?;
                if let Some(map) = val.as_object_mut() {
                    map.entry("apiVersion")
                        .or_insert_with(|| Value::String(api_version.clone()));
                    map.entry("kind")
                        .or_insert_with(|| Value::String(kind.to_owned()));
                }
                items.push(val);
            }
            Ok(ResourceListOutcome::Items(items))
        }
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(ResourceListOutcome::NotFound),
        Err(kube::Error::Api(status)) if status.code == 403 => {
            Ok(ResourceListOutcome::Forbidden(format!(
                "RBAC denied listing {kind} (admissionregistration.k8s.io/{version}): {}",
                status.message
            )))
        }
        Err(err) => Err(map_kube_error(
            &format!("list {kind} (admissionregistration.k8s.io/{version})"),
            &err,
        )),
    }
}
