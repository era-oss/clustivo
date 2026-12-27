//! Layer 1 pure-Rust, zero-I/O, zero-`tokio` computational analysis engine.
//!
//! Provides:
//! - [`sanitizer`]: Popeye-style cluster sanitizer rule engine (`CLV-101..CLV-555`, 0..=100 score)
//! - [`triage`]: Derived worst-pod workload status, exit-code diagnostics, and restart anomaly scoring
//! - [`topology`]: 4-layout `petgraph` resource map (`Architecture`, `Lanes`, `Grouped`, `Force`),
//!   kind bridging, 1/2-hop ego maps, blast radius, and 1,500-node safety guard
//! - [`xray`]: Cycle-safe `ownerReferences` + selector hierarchy tree with health rollups
//! - [`node_topology`]: `Region -> Zone -> Node -> Pods` grouping with CPU/Mem/Pod/GPU/DRA ratios
//! - [`reachability`]: Static zero-agent `NetworkPolicy` + `CiliumNetworkPolicy` L3/L4/L7 matrix
//! - [`rbac`]: Effective RBAC subject tree, reverse `who_can`, and escalation risk detection
//! - [`capacity`]: Unified `kube-capacity` matrix, namespace rollup, and rightsizing estimates
//! - [`rightsizing`]: VPA (`autoscaling.k8s.io/v1`) parser, PR-ready strategic-merge patches,
//!   and PDB / single-replica reliability guardrails (`F-14.1`, `F-14.3`)
//! - [`timeline`]: Change timeline correlator with collision compaction and failure correlation
//! - [`upgrade`]: Offline Kubernetes upgrade readiness & API-deprecation scanner (`v1.25..v1.36+`)
//! - [`tls`]: Pure-Rust DER/PEM X.509 certificate inspector & `cert-manager.io` CRD correlator
//! - [`cloud_iam`]: AWS IRSA / Pod Identity / `aws-auth`, GCP WIF & Azure AKS Workload ID analyzer
//! - [`local_dev`]: Local development cluster detector (`k3d`, `kind`, `minikube`, `OrbStack`,
//!   `Colima`, `Rancher Desktop`, `Docker Desktop`, `vCluster`)
//! - [`policy`]: Declarative guardrail rule pack evaluator & OASIS SARIF 2.1.0 JSON exporter
//! - [`templates`]: 36 built-in production-ready Kubernetes YAML templates w/ cluster-aware dimming
//! - [`sweep`]: `:all` exhaustive sweep filter, RFC 9535 JSONPath engine & event burst histogram
//! - [`heatmap`]: High-density Pod/Node tile heatmap grouping & coloring engine
//! - [`snapshot_diff`]: Point-in-time Cluster Config Snapshot structural diff with volatile stripping
//! - [`webhooks`]: Admission webhook, `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy` risk analyzer (`F-05.8`, `F-20.3`)
//! - [`operators`]: Auto-activated ecosystem operator micro-views for 8 major operators (`F-05.6`)
//!   plus conditional module visibility detector ([`detect_cluster_ecosystem_modules`])
//! - [`autoscaling`]: Free local-first Auto Scaling Dashboard engine (KEDA, HPA, Karpenter, VPA,
//!   Cluster Autoscaler, Virtual Node Pools, Pending Pods, and Scaling Activity Events)
//! - [`device_resources`]: Multi-vendor GPU extended-resource Node matrix & DRA
//!   `ResourceSlice`↔`ResourceClaim` allocation join engine
//! - [`eso`]: External Secrets Operator (ESO) 6-family analyzer with strict secret redaction
//! - [`blame`]: Server-Side Apply `managedFields` line-by-line YAML blame & conflict detector (`F-20.1`)
//! - [`orphans`]: 25-kind orphaned & unused resource sweeper with annotation suppression (`F-20.2`)
//! - [`policy_reports`]: `wgpolicyk8s.io/v1alpha2` PolicyReport & Gatekeeper Constraint parser (`F-20.3`)
//! - [`attack_paths`]: Multi-hop DevSec toxic-combination attack-path analyzer (`F-20.4`)
//! - [`startup_waterfall`]: Pod startup latency phase breakdown & bottleneck detector (`F-20.6`)
//! - [`incidents`]: Topology-correlated alert, warning event & workload incident clustering (`F-20.6`)
//! - [`hubble_flows`]: Cilium Hubble Relay NDJSON parser & L7 latency aggregator (`F-23.3`)
//! - [`optimizer`]: Autonomous optimization planner & minimal unified diff generator (`F-23.4`)
//! - [`capi`]: Cluster API (`CAPI`) read-only cluster/machine inventory inspector (`F-23.5`)
//! - [`pipelines`]: Tekton & Argo Workflows CI/CD parser + `https://`-only IDP cards (`F-23.7`)
//! - [`runtime_security`]: Falco & Tetragon runtime security stream parser & deduplicator (`F-23.8`)
//! - [`federation`]: Karmada, OCM & Rancher Fleet multi-cluster federation inspector (`F-23.9`)
//! - [`template_lint`]: Offline Helm/Kustomize static template & rendered manifest linter (`F-23.10`)
//! - [`openapi_form`]: Pure in-memory client-side CRD OpenAPI v3 form schema builder & validator (`P1-2`)
//! - [`billing_csv`]: Pure in-memory local Cloud Billing CSV importer, reconciliation & formula-safe exporter (`P2-2`)

pub mod ai_bundle;
pub mod ai_gpu;
pub mod attack_paths;
pub mod autofix;
pub mod autoscaling;
pub mod billing_csv;
pub mod blame;
pub mod capacity;
pub mod capi;
pub mod cloud_iam;
pub mod cnpg;
pub mod compliance;
pub mod crossplane;
pub mod device_resources;
pub mod dns_probe;
pub mod env_compare;
pub mod eso;
pub mod federation;
pub mod gitops_trace;
pub mod heatmap;
mod helpers;
pub mod hubble_flows;
pub mod images;
pub mod incidents;
pub mod kueue;
pub mod local_dev;
pub mod node_topology;
pub mod oci_layers;
pub mod openapi_form;
pub mod openeverest;
pub mod operators;
pub mod optimizer;
pub mod orphans;
pub mod pipelines;
pub mod policy;
pub mod policy_reports;
pub mod rbac;
pub mod rca;
pub mod reachability;
pub mod rightsizing;
pub mod runtime_security;
pub mod sanitizer;
pub mod scheduling;
pub mod slice;
pub mod snapshot_diff;
pub mod startup_waterfall;
pub mod sweep;
pub mod template_lint;
pub mod templates;
pub mod timeline;
pub mod tls;
pub mod topology;
pub mod traces;
pub mod triage;
pub mod upgrade;
pub mod vcluster_lineage;
pub mod webhooks;
pub mod what_if;
pub mod xray;

pub use ai_bundle::{
    BUNDLE_REDACTED_MARKER, DEFAULT_DIAGNOSTIC_BUNDLE_MAX_BYTES, DiagnosticBundleInput,
    build_diagnostic_bundle, build_error_log_diagnostic_bundle, redact_bundle_text,
};
pub use ai_gpu::{IDLE_GPU_UTIL_THRESHOLD_PCT, analyze_ai_workloads};
pub use attack_paths::{
    MAX_ATTACK_PATH_CHAINS, analyze_attack_paths, analyze_attack_paths_with_runtime,
    analyze_attack_paths_with_scope, canonical_attack_object_key,
};
pub use autofix::{SUPPORTED_AUTOFIX_RULES, generate_autofix_patch};
pub use autoscaling::{analyze_autoscaling, analyze_autoscaling_raw};
pub use billing_csv::{
    MAX_BILLING_CSV_BYTES, MAX_BILLING_CSV_ROWS, MAX_BILLING_RECONCILIATION_ROWS,
    MAX_CSV_RECORD_BYTES, detect_billing_provider, neutralize_csv_formula_cell,
    parse_and_reconcile_billing_csv, reconcile_billing_report_with_snapshot,
    render_billing_reconciliation_csv,
};
pub use blame::compute_yaml_blame;
pub use capacity::{
    LocalPricingConfig, RightsizingKind, RightsizingRecommendation, compute_capacity_matrix,
    compute_namespace_capacity, compute_pvc_disk_usage, compute_rightsizing_recommendations,
};
pub use capi::inspect_cluster_api;
pub use cloud_iam::{analyze_cloud_iam, summarize_cloud_iam_by_provider};
pub use cnpg::analyze_cnpg_raw;
pub use compliance::evaluate_compliance_scorecard;
pub use crossplane::{CrossplaneAnalysisInput, analyze_crossplane_raw};
pub use device_resources::{analyze_device_resources, analyze_device_resources_raw};
pub use dns_probe::{
    analyze_dns_and_connectivity, attach_active_probe_result, parse_active_dns_probe_output,
};
pub use env_compare::{
    build_environment_compare_matrix, render_compare_matrix_csv, render_compare_matrix_markdown,
};
pub use eso::{analyze_external_secrets, analyze_external_secrets_raw};
pub use federation::inspect_federation;
pub use gitops_trace::trace_gitops_provenance;
pub use heatmap::{
    HeatmapColorBy, HeatmapGroup, HeatmapGroupBy, HeatmapSeverity, HeatmapTile, PodHeatmap,
    build_node_heatmap, build_pod_heatmap,
};
pub use hubble_flows::{
    MAX_HUBBLE_FLOWS, aggregate_hubble_l7_summaries, hubble_flow_window_secs,
    hubble_flows_to_traffic_edges, hubble_summaries_to_traffic_edges,
    hubble_summaries_to_traffic_edges_with_window_secs, parse_hubble_flow_json_line,
    parse_hubble_flow_ndjson,
};
pub use images::build_image_inventory;
pub use incidents::{INCIDENT_CORRELATION_WINDOW_MS, build_correlated_incidents};
pub use kueue::{KueueJobSetRawInput, analyze_kueue_and_jobset, analyze_kueue_from_snapshot};
pub use local_dev::{
    detect_local_dev_cluster, detect_local_dev_clusters, detect_local_dev_from_signals,
};
pub use node_topology::{
    NodePodSummary, NodeTopology, NodeTopologyCard, RegionTopologyGroup, ResourceRatio,
    ZoneTopologyGroup, build_node_topology,
};
pub use oci_layers::{
    MAX_DUPLICATE_GROUPS, MAX_LAYER_DIFF_ENTRIES, MAX_PATH_DEPTH, MAX_TREE_NODES, MAX_VFS_ENTRIES,
    analyze_oci_image_layers,
};
pub use openapi_form::{
    MAX_FORM_DEPTH, MAX_FORM_FIELDS, build_openapi_form_schema, build_openapi_form_schema_from_doc,
    get_json_value_at_path, is_excluded_form_kind, set_json_value_at_path,
    validate_openapi_form_values,
};
pub use openeverest::analyze_openeverest_raw;
pub use operators::{detect_cluster_ecosystem_modules, detect_operators, extract_operator_summary};
pub use optimizer::{build_optimization_plan, render_minimal_unified_diff};
pub use orphans::{scan_orphaned_resources, scan_orphaned_resources_with_verified_crds};
pub use pipelines::{extract_workload_idp_cards, inspect_pipelines};
pub use policy::{
    PolicyEvalOptions, default_pod_security_policy_pack, evaluate_policy_pack,
    evaluate_policy_pack_with_options, export_sarif_2_1_0, export_sarif_2_1_0_string,
};
pub use policy_reports::{
    index_policy_findings_by_target, parse_policy_reports, parse_policy_reports_in_namespace,
};
pub use rbac::{
    RbacPermissionMatch, RbacRiskFinding, build_rbac_subject_tree, detect_rbac_escalation_risks,
    who_can,
};
pub use rca::{
    RcaAnalysisInput, render_rca_dossier_json, render_rca_dossier_markdown, run_rca_playbook,
};
pub use reachability::compute_reachability;
pub use rightsizing::{
    ParsedVpa, VpaContainerRecommendation, WorkloadReliabilityGuardrail, assess_drain_pdb_risks,
    assess_workload_reliability, classify_pod_containers, extract_pod_resize_status,
    generate_rightsizing_patch_yaml, parse_vpa_recommendations, resolve_pod_owner_workload,
    summarize_reliability_guardrails,
};
pub use runtime_security::{
    MAX_RUNTIME_ALERTS, dedup_runtime_alerts, parse_falco_event_json, parse_tetragon_event_json,
    parse_tetragon_tracing_policies,
};
pub use sanitizer::{
    SanitizerContext, SanitizerOptions, SanitizerRule, run_sanitizer, run_sanitizer_with_options,
};
pub use scheduling::analyze_stranded_capacity;
pub use slice::slice_manifests_to_paths;
pub use snapshot_diff::{diff_cluster_snapshots, render_canonical_yaml, strip_volatile_json};
pub use startup_waterfall::compute_pod_startup_waterfall;
pub use sweep::{
    DEFAULT_GLOBAL_SEARCH_LIMIT, DEFAULT_SWEEP_MAX_RECORDS, EventBurstBucket, EventBurstHistogram,
    JsonPathError, compute_event_burst_histogram, eval_jsonpath, event_histogram_to_json,
    export_jsonpath_csv, export_jsonpath_json, global_search_snapshots, matches_label_selector_str,
    project_custom_view_columns, run_jsonpath_query, sweep_all_resources,
};
pub use template_lint::{
    lint_helm_template_sources, lint_kustomization_yaml, lint_rendered_manifests,
};
pub use templates::{BUILTIN_TEMPLATE_COUNT, builtin_yaml_templates, list_yaml_templates};
pub use timeline::{
    CorrelatedTimelineItem, build_change_timeline, compact_timeline_entries, correlate_timeline,
};
pub use tls::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, ParsedX509Certificate, analyze_pod_certificate_requests,
    inspect_tls_certs, parse_x509_certificate,
};
pub use topology::{
    FORCE_LAYOUT_MAX_NODES, MAX_TOPOLOGY_NODES, TopologyOptions, build_topology,
    compute_blast_radius, graph_namespaces,
};
pub use traces::{
    TraceFilterOptions, build_trace_analytics_report, decode_otlp_trace_protobuf,
    export_traces_to_json, filter_traces, parse_otlp_trace_json, percentile_sorted,
};
pub use triage::{
    RestartAnomaly, classify_container_role, classify_pod_state, derive_cronjob_status,
    derive_workload_status, derive_workload_status_from_snapshot, restart_anomaly_score,
    triage_pod, triage_pod_with_events,
};
pub use upgrade::{
    API_DEPRECATION_MATRIX, ApiDeprecationRule, K8sVersion, deprecation_matrix,
    lookup_deprecation_rule, parse_k8s_version, scan_upgrade_readiness,
};
pub use vcluster_lineage::analyze_vcluster_lineage;
pub use webhooks::{
    DEFAULT_CRITICAL_NAMESPACES, DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS, analyze_webhook_objects,
    analyze_webhook_objects_with_context, analyze_webhooks, analyze_webhooks_with_context,
    resolve_effective_critical_namespaces, summarize_webhooks_by_config,
};
pub use what_if::simulate_what_if;
pub use xray::build_xray_tree;
