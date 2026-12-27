//! Layer 1 Kubernetes API engine (`kube`, aggregated discovery, reflectors, mutations,
//! logs/exec/port-forward, RBAC SSAR/SSRR, control-plane probing, metrics/Prometheus/kubelet,
//! OpenAPI v3 schema cache, HTTP burst benchmark, and the `fakekube` in-process mock K8s server).

pub mod auth_health;
pub mod benchmark;
pub mod codec;
pub mod control_plane;
pub mod crossplane;
pub mod discovery;
pub mod dns_probe_exec;
pub mod error;
pub mod exec;
#[cfg(any(test, feature = "test-support"))]
pub mod fakekube;
#[cfg(test)]
mod fakekube_tests;
pub mod image_freshness;
pub mod kubeconfig;
pub mod local_clusters;
pub mod logs;
pub mod metrics;
pub mod mutations;
pub mod network;
pub mod openapi;
pub mod pool;
pub mod portforward;
pub mod projection;
pub mod rbac;
pub mod watch;
pub mod webhooks;

pub use auth_health::{
    ParsedKubeCert, inspect_kubeconfig_auth_health, inspect_kubeconfig_files,
    parse_x509_validity_and_subject,
};
pub use benchmark::{
    MAX_BENCHMARK_CONCURRENCY, MAX_BENCHMARK_DURATION, MAX_BENCHMARK_REQUESTS,
    build_latency_histogram, compute_percentile, is_sensitive_response_header,
    parse_http1_response_head, parse_x509_cert_summary, redact_response_headers,
    resolve_verified_loopback_addr, run_http_benchmark_for_endpoint, run_http_diagnostic_bench,
};
pub use codec::{
    DecodedSecretEntry, build_secret_data_patch_raw, decode_secret_entries,
    strip_neat_gitops_fields, strip_neat_gitops_fields_in_place, strip_neat_gitops_yaml,
};
pub use control_plane::{ControlPlaneProber, parse_verbose_health_failures};
pub use crossplane::{
    CLUSTIVO_RECONCILE_ANNOTATION, CROSSPLANE_APIEXTENSIONS_GROUP, CROSSPLANE_PAUSED_ANNOTATION,
    CROSSPLANE_PKG_GROUP, CrossplaneRawSnapshot, XrdDynamicGvk, build_crossplane_annotation_patch,
    detect_crossplane_crds, extract_xr_resource_refs, extract_xrd_dynamic_gvks,
    fetch_crossplane_resources, patch_crossplane_annotation,
};
pub use discovery::{
    AiWorkloadRawSnapshot, ArgoCdRawSnapshot, AutoScalingRawSnapshot, CapiRawSnapshot,
    CnpgRawSnapshot, DEFAULT_SWEEP_ALL_MAX_RECORDS, DiscoveredResource, DiscoveryCache,
    DraRawSnapshot, EsoRawSnapshot, FederationRawSnapshot, FlaggerRawSnapshot, FluxRawSnapshot,
    KueueJobSetRawSnapshot, OpenEverestRawSnapshot, PipelinesRawSnapshot, PrinterColumnSpec,
    RuntimeSecurityPodKind, RuntimeSecurityPodTarget, RuntimeSecurityRawSnapshot,
    VeleroRawSnapshot, classify_resource_category, detect_pipeline_crds,
    fetch_ai_workload_resources, fetch_argocd_resources, fetch_autoscaling_resources,
    fetch_capi_resources, fetch_cnpg_resources, fetch_dra_resources, fetch_eso_resources,
    fetch_federation_resources, fetch_flagger_resources, fetch_flux_resources,
    fetch_flux_resources_with_discovery, fetch_kueue_and_jobset_resources,
    fetch_openeverest_resources, fetch_pipeline_resources, fetch_pod_certificate_requests,
    fetch_runtime_security_resources, fetch_velero_resources, find_runtime_security_pods,
    has_capi_crds, has_federation_crds, has_tetragon_crds, list_ip_addresses, list_service_cidrs,
    list_volume_attributes_classes, sweep_all_resources,
};
pub use dns_probe_exec::{
    DEFAULT_DNS_PROBE_IMAGE, DNS_PROBE_POD_LABEL_KEY, DNS_PROBE_POD_LABEL_VALUE,
    failed_active_probe_result, run_ephemeral_dns_probe, validate_dns_probe_host,
    validate_dns_probe_image,
};
pub use error::{
    DeviceCodeHint, SignInRequired, detect_encrypted_client_key, encrypted_client_key_error,
    ensure_rustls_provider, is_sign_in_error, map_kube_error, parse_device_code_hint,
    parse_pem_ca_bundle, quote_stderr_for_display,
};
pub use exec::{
    NodeDebugPodSpec, PodExecCleanupGuard, PodExecIoParts, PodExecOptions, PodExecSession,
    attach_ephemeral_container, attach_pod, create_node_debug_pod, delete_node_debug_pod, exec_pod,
    wait_for_pod_running,
};
pub use image_freshness::{
    DockerRegistryAuth, ParsedImageRef, load_docker_registry_auth_readonly,
    load_local_container_registry_auth_readonly, parse_image_ref, parse_oci_tags_json,
    pick_latest_semver_tag,
};
pub use kubeconfig::{
    DetectedAuthProvider, InteractiveExecOutcome, InteractiveExecProgress, KubeconfigCatalog,
    KubeconfigWatcher, MAX_INTERACTIVE_EXEC_WAIT, ResolvedKubeContext,
    build_kube_config_for_context, build_kube_config_with_options, clamp_interactive_exec_timeout,
    detect_auth_provider, parse_kubeconfig_file, parse_kubeconfig_str, probe_exec_plugin,
    stable_cluster_id, wait_for_interactive_exec_plugin,
};
pub use local_clusters::{
    build_devpod_delete_argv, build_devpod_ssh_argv, build_devpod_stop_argv, build_devpod_up_argv,
    build_vcluster_sleep_argv, build_vcluster_wakeup_argv, detect_devpod_binary,
    detect_vcluster_binary, list_devpod_workspaces, list_vcluster_sleep_statuses,
    parse_devpod_workspaces, parse_vcluster_sleep_statuses, validate_local_target_name,
};
pub use logs::{
    DEFAULT_MAX_LOG_STREAMS, ResolvedLogTarget, deduplicated_log_namespaces,
    deterministic_pod_color_index, fetch_pod_logs_once, parse_log_line, stream_logs,
    stream_logs_watching_rollout, strip_ansi_escapes,
};
pub use metrics::{
    CfsAndOomMetrics, DcgmGpuMetrics, DcgmGpuQueries, DiscoveredPrometheusService,
    ExternalPrometheusClient, ExternalPrometheusClientCert, HubbleL7PrometheusSnapshot,
    HubbleL7PromqlQueries, MetricsClient, PrometheusVolumeStatTuple, PvcVolumePromqlQueries,
    TrafficEdgePromqlQueries, build_hubble_istio_promql, build_hubble_l7_promql,
    build_pvc_volume_stats_promql, fetch_kubelet_stats_summary, fetch_prometheus_volume_stats,
    inject_cluster_label_into_promql, kubelet_node_stats_to_volume_series,
    normalize_prometheus_usage_series, parse_hubble_istio_traffic_edges,
    parse_hubble_l7_prometheus_metrics, parse_kubelet_stats_summary,
    parse_prometheus_alerts_response, parse_prometheus_response, parse_prometheus_volume_stats,
    promql_cpu_cfs_throttling, promql_dcgm_gpu_utilization, promql_hubble_istio_edges,
    promql_node_psi, promql_oom_kills, promql_tetragon_policy_events, query_hubble_l7_metrics,
};
pub use mutations::{
    ApplyOutcome, DrainOptions, DrainReport, MAX_CONTAINER_FILE_READ_BYTES,
    MAX_CONTAINER_FILE_UPLOAD_BYTES, MAX_CONTAINER_TAR_DOWNLOAD_BYTES, SSA_FIELD_MANAGER,
    apply_pod_resize, apply_yaml, cordon_node, create_velero_backup, delete_resource,
    download_container_tar_archive, drain_node, evict_pod, export_service_account_kubeconfig,
    fetch_resource_yaml, force_finalize, list_container_files, manifest_dependency_tier,
    parse_ls_la_output, patch_flagger_canary, patch_node_taints_labels, patch_secret_data,
    patch_secret_data_raw, preview_pod_resize, read_container_file, resize_pvc, reveal_secret,
    reveal_secret_entries, rollout_pause, rollout_restart, rollout_resume, rollout_rollback,
    sanitize_container_path, scale_workload, set_default_ingress_class,
    sort_manifests_by_dependency, suspend_job_or_cronjob, tail_container_file_lines,
    trigger_cronjob, uncordon_node, update_pvc_volume_attributes_class, upload_container_file,
    validate_pod_resize_against_live_pod,
};
pub use network::{
    ApiRateLimiter, DEFAULT_SSH_TUNNEL_READY_TIMEOUT, DefaultSshTunnelHook,
    ResolvedNetworkEndpoint, SSH_TUNNEL_STDERR_RING_BYTES, SshTunnelEndpointHook, SshTunnelHandle,
    SshTunnelSpec, TlsOverrideOptions, apply_network_profile_to_kube_config,
    apply_tls_override_to_kube_config, matches_no_proxy, resolve_network_endpoint,
    validate_client_key_not_encrypted, validate_client_key_not_encrypted_with_base_dir,
};
pub use openapi::{
    DEFAULT_OPENAPI_CACHE_CAPACITY, MAX_RAW_SCHEMA_DEFS, MAX_RAW_SCHEMA_JSON_BYTES,
    OpenApiSchemaCache, group_version_index_key, parse_openapi_v2_document,
    parse_openapi_v3_document,
};
pub use pool::{ClusterPool, ClusterSession, active_cancel_bridge_count};
pub use portforward::{PortForwardManager, resolve_target_pod};
pub use projection::{compute_derived_pod_health, eval_simple_jsonpath, project_dynamic_object};
pub use rbac::{RbacEvaluator, rules_allow};
pub use watch::{
    INITIAL_CHUNK_SIZE, MAX_CONCURRENT_NAMESPACE_LISTS, WatchBatch, WatchKey, WatchManager,
};
pub use webhooks::{
    AdmissionWebhookSnapshot, PolicyReportFetchSnapshot, fetch_admission_webhooks,
    fetch_policy_reports, probe_webhook_audit_context,
};
