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
//! - [`blame`]: Server-Side Apply `managedFields` line-by-line YAML blame & conflict detector (`F-20.1`)
//! - [`orphans`]: 25-kind orphaned & unused resource sweeper with annotation suppression (`F-20.2`)
//! - [`policy_reports`]: `wgpolicyk8s.io/v1alpha2` PolicyReport & Gatekeeper Constraint parser (`F-20.3`)
//! - [`attack_paths`]: Multi-hop DevSec toxic-combination attack-path analyzer (`F-20.4`)
//! - [`startup_waterfall`]: Pod startup latency phase breakdown & bottleneck detector (`F-20.6`)
//! - [`incidents`]: Topology-correlated alert, warning event & workload incident clustering (`F-20.6`)

pub mod attack_paths;
pub mod blame;
pub mod capacity;
pub mod cloud_iam;
pub mod heatmap;
mod helpers;
pub mod incidents;
pub mod local_dev;
pub mod node_topology;
pub mod operators;
pub mod orphans;
pub mod policy;
pub mod policy_reports;
pub mod rbac;
pub mod reachability;
pub mod rightsizing;
pub mod sanitizer;
pub mod snapshot_diff;
pub mod startup_waterfall;
pub mod sweep;
pub mod templates;
pub mod timeline;
pub mod tls;
pub mod topology;
pub mod triage;
pub mod upgrade;
pub mod webhooks;
pub mod xray;

pub use attack_paths::{MAX_ATTACK_PATH_CHAINS, analyze_attack_paths, canonical_attack_object_key};
pub use blame::compute_yaml_blame;
pub use capacity::{
    LocalPricingConfig, RightsizingKind, RightsizingRecommendation, compute_capacity_matrix,
    compute_namespace_capacity, compute_pvc_disk_usage, compute_rightsizing_recommendations,
};
pub use cloud_iam::{analyze_cloud_iam, summarize_cloud_iam_by_provider};
pub use heatmap::{
    HeatmapColorBy, HeatmapGroup, HeatmapGroupBy, HeatmapSeverity, HeatmapTile, PodHeatmap,
    build_node_heatmap, build_pod_heatmap,
};
pub use incidents::{INCIDENT_CORRELATION_WINDOW_MS, build_correlated_incidents};
pub use local_dev::{
    detect_local_dev_cluster, detect_local_dev_clusters, detect_local_dev_from_signals,
};
pub use node_topology::{
    NodePodSummary, NodeTopology, NodeTopologyCard, RegionTopologyGroup, ResourceRatio,
    ZoneTopologyGroup, build_node_topology,
};
pub use operators::{detect_operators, extract_operator_summary};
pub use orphans::scan_orphaned_resources;
pub use policy::{
    PolicyEvalOptions, default_pod_security_policy_pack, evaluate_policy_pack,
    evaluate_policy_pack_with_options, export_sarif_2_1_0, export_sarif_2_1_0_string,
};
pub use policy_reports::{index_policy_findings_by_target, parse_policy_reports};
pub use rbac::{
    RbacPermissionMatch, RbacRiskFinding, build_rbac_subject_tree, detect_rbac_escalation_risks,
    who_can,
};
pub use reachability::compute_reachability;
pub use rightsizing::{
    ParsedVpa, VpaContainerRecommendation, WorkloadReliabilityGuardrail, assess_drain_pdb_risks,
    assess_workload_reliability, classify_pod_containers, extract_pod_resize_status,
    generate_rightsizing_patch_yaml, parse_vpa_recommendations, resolve_pod_owner_workload,
    summarize_reliability_guardrails,
};
pub use sanitizer::{
    SanitizerContext, SanitizerOptions, SanitizerRule, run_sanitizer, run_sanitizer_with_options,
};
pub use snapshot_diff::{diff_cluster_snapshots, render_canonical_yaml, strip_volatile_json};
pub use startup_waterfall::compute_pod_startup_waterfall;
pub use sweep::{
    DEFAULT_GLOBAL_SEARCH_LIMIT, DEFAULT_SWEEP_MAX_RECORDS, EventBurstBucket, EventBurstHistogram,
    JsonPathError, compute_event_burst_histogram, eval_jsonpath, event_histogram_to_json,
    export_jsonpath_csv, export_jsonpath_json, global_search_snapshots, matches_label_selector_str,
    run_jsonpath_query, sweep_all_resources,
};
pub use templates::{BUILTIN_TEMPLATE_COUNT, builtin_yaml_templates, list_yaml_templates};
pub use timeline::{
    CorrelatedTimelineItem, build_change_timeline, compact_timeline_entries, correlate_timeline,
};
pub use tls::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, ParsedX509Certificate, inspect_tls_certs, parse_x509_certificate,
};
pub use topology::{
    FORCE_LAYOUT_MAX_NODES, MAX_TOPOLOGY_NODES, TopologyOptions, build_topology,
    compute_blast_radius, graph_namespaces,
};
pub use triage::{
    RestartAnomaly, classify_container_role, classify_pod_state, derive_workload_status,
    restart_anomaly_score, triage_pod, triage_pod_with_events,
};
pub use upgrade::{
    API_DEPRECATION_MATRIX, ApiDeprecationRule, K8sVersion, deprecation_matrix,
    lookup_deprecation_rule, parse_k8s_version, scan_upgrade_readiness,
};
pub use webhooks::{
    DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS, analyze_webhook_objects, analyze_webhooks,
    summarize_webhooks_by_config,
};
pub use xray::build_xray_tree;
