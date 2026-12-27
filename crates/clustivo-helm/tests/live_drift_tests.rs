//! Unit tests for `clustivo_helm::live_drift` (`UPG-1`).

use clustivo_helm::{
    REDACTED_SECRET_VALUE, compute_helm_live_drift, extract_helm_manifest_objects,
    redact_secret_manifest_values,
};
use clustivo_types::{
    ClusterId, HelmReleaseDetail, HelmReleaseSummary, HelmStorageDriver, LocalDriftStatus,
};
use serde_json::json;

fn make_release(
    namespace: &str,
    name: &str,
    revision: u32,
    manifest_yaml: &str,
) -> HelmReleaseDetail {
    HelmReleaseDetail {
        summary: HelmReleaseSummary {
            cluster_id: ClusterId::from("cluster-a"),
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            revision,
            status: "deployed".to_owned(),
            chart_name: "demo".to_owned(),
            chart_version: "1.2.3".to_owned(),
            app_version: "2.0.0".to_owned(),
            updated_epoch_ms: 1_750_000_000_000,
            storage_driver: HelmStorageDriver::Secret,
        },
        manifest_yaml: manifest_yaml.to_owned(),
        ..HelmReleaseDetail::default()
    }
}

#[test]
fn extract_skips_empty_and_comment_only_yaml_documents() {
    let empty = extract_helm_manifest_objects("", Some("payments"));
    assert!(empty.objects.is_empty());
    assert!(empty.warnings.is_empty());
    assert_eq!(empty.redacted_secret_count, 0);

    let comment_only = r#"
# Source: demo/templates/notes.yaml
---
# disabled resource
---
...
"#;
    let only_comments = extract_helm_manifest_objects(comment_only, Some("payments"));
    assert!(only_comments.objects.is_empty());
    assert!(only_comments.warnings.is_empty());

    let mixed = r#"
# leading comment
---
# Source: demo/templates/configmap.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
data:
  mode: prod
---
# empty comment-only document
---

---
# Source: demo/templates/service.yaml
apiVersion: v1
kind: Service
metadata:
  name: app-svc
spec:
  ports:
    - port: 8080
---
...
"#;
    let extracted = extract_helm_manifest_objects(mixed, Some("payments"));
    assert!(
        extracted.warnings.is_empty(),
        "warnings: {:?}",
        extracted.warnings
    );
    assert_eq!(extracted.objects.len(), 2);
    assert_eq!(extracted.objects[0].kind, "ConfigMap");
    assert_eq!(extracted.objects[0].namespace.as_deref(), Some("payments"));
    assert_eq!(extracted.objects[0].name, "app-cfg");
    assert_eq!(extracted.objects[1].kind, "Service");
    assert_eq!(extracted.objects[1].namespace.as_deref(), Some("payments"));
    assert_eq!(extracted.objects[1].name, "app-svc");
}

#[test]
fn extract_flattens_lists_and_warns_on_unprocessable_docs() {
    let yaml = r#"
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: cm-from-list
  - null
  - apiVersion: v1
    kind: List
    items:
      - apiVersion: v1
        kind: Service
        metadata:
          name: svc-from-nested-list
---
apiVersion: v1
kind: List
metadata:
  name: broken-list
---
apiVersion: v1
kind: List
items: "not-an-array"
---
"just a bare string"
---
apiVersion: v1
kind: ConfigMap
metadata: {}
"#;
    let extracted = extract_helm_manifest_objects(yaml, Some("apps"));
    assert_eq!(extracted.objects.len(), 2);
    assert_eq!(extracted.objects[0].name, "cm-from-list");
    assert_eq!(extracted.objects[1].name, "svc-from-nested-list");
    assert!(
        extracted.warnings.len() >= 4,
        "expected warnings for broken lists, bare string, and missing metadata.name; got {:?}",
        extracted.warnings
    );
}

#[test]
fn extract_warns_when_nested_list_exceeds_max_depth() {
    let yaml = r#"
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: List
    items:
      - apiVersion: v1
        kind: List
        items:
          - apiVersion: v1
            kind: List
            items:
              - apiVersion: v1
                kind: List
                items:
                  - apiVersion: v1
                    kind: ConfigMap
                    metadata:
                      name: too-deep
"#;
    let extracted = extract_helm_manifest_objects(yaml, Some("apps"));
    assert!(extracted.objects.is_empty());
    assert!(
        extracted.warnings.iter().any(|w| w.contains("max depth")),
        "expected max depth warning, got {:?}",
        extracted.warnings
    );
}

#[test]
fn secret_values_are_redacted_before_returning_or_diffing() {
    let local_secret_b64 = "c3VwZXItc2VjcmV0LWxvY2Fs";
    let local_string_secret = "hunter2-local-plain";
    let live_secret_b64 = "c3VwZXItc2VjcmV0LWxpdmU=";

    let manifest_yaml = format!(
        r#"
apiVersion: v1
kind: Secret
metadata:
  name: db-creds
data:
  DB_PASSWORD: {local_secret_b64}
  EXTRA_KEY: YWJj
stringData:
  API_TOKEN: {local_string_secret}
---
apiVersion: v1
kind: secret
metadata:
  name: malformed-secret
data: "not-a-map-secret-value"
"#
    );

    let extracted = extract_helm_manifest_objects(&manifest_yaml, Some("prod"));
    assert!(extracted.warnings.is_empty());
    assert_eq!(extracted.objects.len(), 2);
    assert_eq!(extracted.redacted_secret_count, 2);

    let rendered_json = format!("{:?}", extracted.objects);
    assert!(!rendered_json.contains(local_secret_b64));
    assert!(!rendered_json.contains(local_string_secret));
    assert!(!rendered_json.contains("YWJj"));
    assert!(!rendered_json.contains("not-a-map-secret-value"));
    assert_eq!(
        extracted.objects[0].manifest.pointer("/data/DB_PASSWORD"),
        Some(&json!(REDACTED_SECRET_VALUE))
    );
    assert_eq!(
        extracted.objects[0]
            .manifest
            .pointer("/stringData/API_TOKEN"),
        Some(&json!(REDACTED_SECRET_VALUE))
    );
    assert_eq!(
        extracted.objects[1].manifest.pointer("/data"),
        Some(&json!(REDACTED_SECRET_VALUE))
    );

    let release = make_release("prod", "payments", 4, &manifest_yaml);
    let live = vec![
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "db-creds",
                "namespace": "prod",
                "resourceVersion": "99"
            },
            "data": {
                "DB_PASSWORD": live_secret_b64
            }
        }),
        json!({
            "apiVersion": "v1",
            "kind": "secret",
            "metadata": {
                "name": "malformed-secret",
                "namespace": "prod"
            },
            "data": "live-not-a-map-secret"
        }),
    ];

    let report = compute_helm_live_drift(&release, &live, 1_750_000_123_456);
    assert_eq!(report.redacted_secret_count, 2);
    assert_eq!(report.drifted_count, 1);
    assert_eq!(report.in_sync_count, 1);
    assert_eq!(report.missing_in_cluster_count, 0);

    let serialized = serde_json::to_string(&report).unwrap_or_default();
    assert!(!serialized.contains(local_secret_b64));
    assert!(!serialized.contains(local_string_secret));
    assert!(!serialized.contains(live_secret_b64));
    assert!(!serialized.contains("YWJj"));
    assert!(!serialized.contains("not-a-map-secret-value"));
    assert!(!serialized.contains("live-not-a-map-secret"));

    let db_entry = report
        .entries
        .iter()
        .find(|e| e.name == "db-creds")
        .unwrap_or_else(|| panic!("expected db-creds entry in {:?}", report.entries));
    assert_eq!(db_entry.status, LocalDriftStatus::Drifted);
    assert!(db_entry.summary.contains("EXTRA_KEY"));
    assert!(db_entry.summary.contains(REDACTED_SECRET_VALUE));
}

#[test]
fn redact_secret_manifest_values_ignores_non_secrets_and_empty_secrets() {
    let mut cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cfg" },
        "data": { "k": "plain-value" }
    });
    assert!(!redact_secret_manifest_values(&mut cm));
    assert_eq!(cm.pointer("/data/k"), Some(&json!("plain-value")));

    let mut empty_secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "empty" },
        "data": {}
    });
    assert!(!redact_secret_manifest_values(&mut empty_secret));
}

#[test]
fn compute_helm_live_drift_classifies_statuses_strips_noise_and_respects_cluster_scope() {
    let manifest_yaml = r#"
# Source: demo/templates/service.yaml
apiVersion: v1
kind: Service
metadata:
  name: api-svc
spec:
  ports:
    - port: 80
---
# Source: demo/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 2
---
# Source: demo/templates/secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: api-secret
data:
  TOKEN: bG9jYWwtdG9rZW4=
---
# Source: demo/templates/missing.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: deleted-cm
data:
  k: v
---
# Source: demo/templates/cluster-role.yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: demo-reader
rules: []
---
# Source: demo/templates/custom-cluster-crd.yaml
apiVersion: custom.example.io/v1
kind: GlobalWidget
metadata:
  name: widget-1
spec:
  enabled: true
"#;

    let release = make_release("payments", "demo", 7, manifest_yaml);
    let live = vec![
        // Service matches after stripping volatile fields + clusterIP
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "api-svc",
                "namespace": "payments",
                "uid": "u-1",
                "resourceVersion": "10",
                "generation": 1,
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "managedFields": [{"manager": "helm"}],
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{}"
                }
            },
            "spec": {
                "clusterIP": "10.96.1.2",
                "clusterIPs": ["10.96.1.2"],
                "ports": [{ "port": 80 }]
            },
            "status": { "loadBalancer": {} }
        }),
        // Deployment drifted (replicas 2 vs 3); volatile revision annotation & status stripped
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "api",
                "namespace": "payments",
                "annotations": {
                    "deployment.kubernetes.io/revision": "5"
                }
            },
            "spec": { "replicas": 3 },
            "status": { "readyReplicas": 3 }
        }),
        // Secret has different value for same key -> InSync after redaction, counted once
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "api-secret", "namespace": "payments" },
            "data": { "TOKEN": "bGl2ZS10b2tlbg==" }
        }),
        // ClusterRole (built-in cluster-scoped)
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": { "name": "demo-reader" },
            "rules": []
        }),
        // Custom cluster-scoped CRD (not in built-in list)
        json!({
            "apiVersion": "custom.example.io/v1",
            "kind": "GlobalWidget",
            "metadata": { "name": "widget-1" },
            "spec": { "enabled": true }
        }),
        // Unrelated live-only Secret must be excluded from report and redacted_secret_count
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "unrelated-live-secret", "namespace": "payments" },
            "data": { "OTHER": "b3RoZXItc2VjcmV0" }
        }),
    ];

    let report = compute_helm_live_drift(&release, &live, 1_750_000_999_000);
    assert_eq!(report.cluster_id, ClusterId::from("cluster-a"));
    assert_eq!(report.namespace, "payments");
    assert_eq!(report.release_name, "demo");
    assert_eq!(report.revision, 7);
    assert_eq!(report.checked_at_epoch_ms, 1_750_000_999_000);
    assert!(
        report.warnings.is_empty(),
        "warnings: {:?}",
        report.warnings
    );

    assert_eq!(report.in_sync_count, 4);
    assert_eq!(report.drifted_count, 1);
    assert_eq!(report.missing_in_cluster_count, 1);
    assert_eq!(report.redacted_secret_count, 1);
    assert_eq!(report.entries.len(), 6);

    let deploy = report
        .entries
        .iter()
        .find(|e| e.name == "api")
        .unwrap_or_else(|| panic!("missing Deployment entry"));
    assert_eq!(deploy.status, LocalDriftStatus::Drifted);
    assert!(deploy.summary.contains("-  replicas: 3"));
    assert!(deploy.summary.contains("+  replicas: 2"));

    let missing = report
        .entries
        .iter()
        .find(|e| e.name == "deleted-cm")
        .unwrap_or_else(|| panic!("missing ConfigMap entry"));
    assert_eq!(missing.status, LocalDriftStatus::LocalOnly);

    let cluster_role = report
        .entries
        .iter()
        .find(|e| e.name == "demo-reader")
        .unwrap_or_else(|| panic!("missing ClusterRole entry"));
    assert_eq!(cluster_role.status, LocalDriftStatus::InSync);
    assert_eq!(cluster_role.namespace, None);

    let widget = report
        .entries
        .iter()
        .find(|e| e.name == "widget-1")
        .unwrap_or_else(|| panic!("missing GlobalWidget entry"));
    assert_eq!(widget.status, LocalDriftStatus::InSync);
    assert_eq!(widget.namespace, None);

    let serialized = serde_json::to_string(&report).unwrap_or_default();
    assert!(!serialized.contains("bG9jYWwtdG9rZW4="));
    assert!(!serialized.contains("bGl2ZS10b2tlbg=="));
    assert!(!serialized.contains("b3RoZXItc2VjcmV0"));
}
