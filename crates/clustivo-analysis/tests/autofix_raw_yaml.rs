use clustivo_analysis::generate_autofix_patch;
use clustivo_types::{
    ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
};
use serde_json::json;

fn deployment_record() -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::new("c1"),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "Deployment".to_owned(),
                plural: "deployments".to_owned(),
                namespaced: true,
                category: ResourceCategory::Workloads,
                short_names: vec!["deploy".to_owned()],
            },
            namespace: Some("app".to_owned()),
            name: "web".to_owned(),
            uid: ResourceUid::new("dep-web"),
        },
        ..ResourceRecord::default()
    }
}

fn service_account_record() -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::new("c1"),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "ServiceAccount".to_owned(),
                plural: "serviceaccounts".to_owned(),
                namespaced: true,
                category: ResourceCategory::Rbac,
                short_names: vec!["sa".to_owned()],
            },
            namespace: Some("app".to_owned()),
            name: "worker-sa".to_owned(),
            uid: ResourceUid::new("sa-worker"),
        },
        ..ResourceRecord::default()
    }
}

fn cronjob_record() -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::new("c1"),
            kind: ResourceKindRef {
                group: "batch".to_owned(),
                version: "v1".to_owned(),
                kind: "CronJob".to_owned(),
                plural: "cronjobs".to_owned(),
                namespaced: true,
                category: ResourceCategory::Workloads,
                short_names: vec!["cj".to_owned()],
            },
            namespace: Some("batch".to_owned()),
            name: "nightly".to_owned(),
            uid: ResourceUid::new("cj-nightly"),
        },
        ..ResourceRecord::default()
    }
}

#[test]
fn autofix_parses_deployment_from_raw_yaml_only() {
    let rec = deployment_record();
    let yaml = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
  labels:
    app.kubernetes.io/name: web # inline comment
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
      - name: app
        image: "registry.example.com:5000/org/web:1.4.2"
        args: ["--host", "0.0.0.0", "--port", "3000"]
        env:
        - name: CONFIG_NOTES
          value: |
            line one
            line two
        ports:
        - containerPort: 3000
          protocol: TCP
        resources: {}
"#;
    let wrapped = json!({ "_rawYaml": yaml });

    let proposal = generate_autofix_patch(&rec, &wrapped, "allow-privilege-escalation")
        .expect("expected valid patch from _rawYaml wrapper");
    assert_eq!(proposal.rule_id, "allow-privilege-escalation");
    assert!(
        proposal
            .patch_yaml
            .contains("allowPrivilegeEscalation: false")
    );
    assert!(proposal.patch_yaml.contains("name: app"));
    assert!(
        proposal
            .unified_diff_preview
            .contains("allowPrivilegeEscalation")
    );
    assert!(!proposal.unified_diff_preview.contains("_rawYaml"));

    let probes = generate_autofix_patch(&rec, &wrapped, "readiness-liveness-probes")
        .expect("expected probe patch using containerPort from _rawYaml");
    assert!(probes.patch_yaml.contains("port: 3000"));
}

#[test]
fn autofix_parses_real_v020_thin_projection_wrapper() {
    let rec = deployment_record();
    let yaml = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: api
          image: ghcr.io/example/api:2.0
          securityContext: { privileged: false }
"#;
    let wrapped = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "web",
            "namespace": "app"
        },
        "_rawYaml": yaml
    });

    let patch = generate_autofix_patch(&rec, &wrapped, "drop-all-capabilities")
        .expect("expected valid patch from real_v020 wrapper");
    assert!(patch.patch_yaml.contains("name: api"));
    assert!(patch.patch_yaml.contains("ALL"));
    assert!(patch.unified_diff_preview.contains("capabilities"));
    assert!(!patch.unified_diff_preview.contains("_rawYaml"));
}

#[test]
fn autofix_parses_cronjob_service_account_and_json_in_raw_yaml() {
    let cj_rec = cronjob_record();
    let cj_yaml = r#"apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
  namespace: batch
spec:
  schedule: "0 2 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: runner
              image: busybox:1.36
"#;
    let cj_wrapped = json!({ "_rawYaml": cj_yaml });
    let cj_patch = generate_autofix_patch(&cj_rec, &cj_wrapped, "read-only-root-filesystem")
        .expect("expected CronJob patch from _rawYaml");
    assert!(cj_patch.patch_yaml.contains("jobTemplate"));
    assert!(cj_patch.patch_yaml.contains("name: runner"));
    assert!(cj_patch.patch_yaml.contains("readOnlyRootFilesystem: true"));

    let sa_rec = service_account_record();
    let sa_wrapped = json!({
        "_rawYaml": "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: worker-sa\n  namespace: app\n"
    });
    let sa_patch = generate_autofix_patch(&sa_rec, &sa_wrapped, "automount-sa-token")
        .expect("expected ServiceAccount patch from _rawYaml");
    assert!(
        sa_patch
            .patch_yaml
            .contains("automountServiceAccountToken: false")
    );

    let dep_rec = deployment_record();
    let json_as_yaml = json!({
        "_rawYaml": r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"app"},"spec":{"template":{"spec":{"containers":[{"name":"app","image":"nginx:1.27"}]}}}}"#
    });
    let json_patch = generate_autofix_patch(&dep_rec, &json_as_yaml, "resource-requests-limits")
        .expect("expected patch when _rawYaml holds JSON");
    assert!(json_patch.patch_yaml.contains("128Mi"));
}

#[test]
fn autofix_handles_malformed_raw_yaml_gracefully_without_panicking() {
    let rec = deployment_record();
    let sa_rec = service_account_record();

    let malformed_cases = [
        json!({ "_rawYaml": "" }),
        json!({ "_rawYaml": "   \n# comment only\n---" }),
        json!({ "_rawYaml": "spec:\n  template: [unclosed" }),
        json!({ "_rawYaml": "spec:\n  name: \"unclosed quote" }),
        json!({ "_rawYaml": "spec:\n\tbad_tab_indent: true" }),
        json!({ "_rawYaml": "- not-a-mapping\n- second-item" }),
        json!({ "_rawYaml": "just a bare scalar" }),
        json!({ "_rawYaml": "apiVersion: apps/v1\ngarbage without colon" }),
        json!({ "_rawYaml": 12345 }),
    ];

    for bad in malformed_cases {
        assert!(
            generate_autofix_patch(&rec, &bad, "allow-privilege-escalation").is_none(),
            "expected None for malformed _rawYaml: {bad}"
        );
        assert!(
            generate_autofix_patch(&rec, &bad, "seccomp-profile").is_none(),
            "expected None for seccomp-profile on malformed _rawYaml: {bad}"
        );
        assert!(
            generate_autofix_patch(&sa_rec, &bad, "automount-sa-token").is_none(),
            "expected None for automount-sa-token on malformed _rawYaml: {bad}"
        );
    }

    // Excessive nesting depth must bail out cleanly instead of overflowing the stack.
    let mut deep = String::new();
    for i in 0..80 {
        deep.push_str(&"  ".repeat(i));
        deep.push_str(&format!("k{i}:\n"));
    }
    let deep_wrapped = json!({ "_rawYaml": deep });
    assert!(generate_autofix_patch(&rec, &deep_wrapped, "seccomp-profile").is_none());
}

#[test]
fn autofix_prefers_structured_spec_when_present() {
    let rec = deployment_record();
    let structured = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web", "namespace": "app" },
        "spec": {
            "template": {
                "spec": {
                    "containers": [{ "name": "structured-c", "image": "web:1" }]
                }
            }
        },
        "_rawYaml": "not valid yaml: [broken"
    });

    let patch = generate_autofix_patch(&rec, &structured, "image-pull-policy")
        .expect("structured spec must take precedence over _rawYaml");
    assert!(patch.patch_yaml.contains("name: structured-c"));
    assert!(patch.patch_yaml.contains("IfNotPresent"));
}

#[test]
fn autofix_parses_yaml_anchors_aliases_and_merge_keys_in_raw_yaml() {
    let rec = deployment_record();
    let yaml = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
x-defaults: &defaults
  imagePullPolicy: Always
  ports:
    - containerPort: 9090
      protocol: TCP
  env:
    - name: MODE
      value: production
x-metrics-port: &metrics_port
  containerPort: 9100
  protocol: TCP
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: app
          image: ghcr.io/example/web:3.0
          <<: *defaults
        - name: sidecar
          image: ghcr.io/example/sidecar:1.0
          ports:
            - *metrics_port
"#;
    let wrapped = json!({ "_rawYaml": yaml });

    let proposal = generate_autofix_patch(&rec, &wrapped, "allow-privilege-escalation")
        .expect("expected valid patch from _rawYaml with anchors, aliases, and merge keys");
    assert!(proposal.patch_yaml.contains("name: app"));
    assert!(proposal.patch_yaml.contains("name: sidecar"));
    assert!(
        proposal
            .patch_yaml
            .contains("allowPrivilegeEscalation: false")
    );
    assert!(!proposal.unified_diff_preview.contains("_rawYaml"));

    let probes = generate_autofix_patch(&rec, &wrapped, "readiness-liveness-probes")
        .expect("expected probe patch resolving merged and aliased containerPort values");
    assert!(probes.patch_yaml.contains("name: app"));
    assert!(probes.patch_yaml.contains("port: 9090"));
    assert!(probes.patch_yaml.contains("name: sidecar"));
    assert!(probes.patch_yaml.contains("port: 9100"));
}
