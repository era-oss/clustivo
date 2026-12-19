//! Layer 1 Kubernetes API engine (`kube`, aggregated discovery, reflectors, mutations,
//! logs/exec/port-forward, RBAC SSAR/SSRR, control-plane probing, metrics/Prometheus proxy,
//! and the `fakekube` in-process mock Kubernetes server).

pub mod codec;
pub mod control_plane;
pub mod discovery;
pub mod error;
pub mod exec;
#[cfg(any(test, feature = "test-support"))]
pub mod fakekube;
#[cfg(test)]
mod fakekube_tests;
pub mod kubeconfig;
pub mod logs;
pub mod metrics;
pub mod mutations;
pub mod network;
pub mod pool;
pub mod portforward;
pub mod projection;
pub mod rbac;
pub mod watch;

pub use control_plane::{ControlPlaneProber, parse_verbose_health_failures};
pub use discovery::{DiscoveredResource, DiscoveryCache, PrinterColumnSpec};
pub use error::{SignInRequired, ensure_rustls_provider, is_sign_in_error, map_kube_error};
pub use exec::{
    NodeDebugPodSpec, PodExecIoParts, PodExecOptions, PodExecSession, attach_ephemeral_container,
    attach_pod, create_node_debug_pod, delete_node_debug_pod, exec_pod,
};
pub use kubeconfig::{
    DetectedAuthProvider, KubeconfigCatalog, KubeconfigWatcher, ResolvedKubeContext,
    build_kube_config_for_context, detect_auth_provider, parse_kubeconfig_file,
    parse_kubeconfig_str, probe_exec_plugin, stable_cluster_id,
};
pub use logs::{DEFAULT_MAX_LOG_STREAMS, ResolvedLogTarget, fetch_pod_logs_once, stream_logs};
pub use metrics::{DiscoveredPrometheusService, MetricsClient, parse_prometheus_response};
pub use mutations::{
    ApplyOutcome, DrainOptions, DrainReport, SSA_FIELD_MANAGER, apply_yaml, cordon_node,
    delete_resource, drain_node, fetch_resource_yaml, force_finalize, patch_secret_data,
    reveal_secret, rollout_restart, scale_workload, uncordon_node,
};
pub use network::{
    DefaultSshTunnelHook, ResolvedNetworkEndpoint, SshTunnelEndpointHook, SshTunnelHandle,
    SshTunnelSpec, apply_network_profile_to_kube_config, matches_no_proxy,
    resolve_network_endpoint,
};
pub use pool::{ClusterPool, ClusterSession};
pub use portforward::{PortForwardManager, resolve_target_pod};
pub use projection::{compute_derived_pod_health, eval_simple_jsonpath, project_dynamic_object};
pub use rbac::{RbacEvaluator, rules_allow};
pub use watch::{
    INITIAL_CHUNK_SIZE, MAX_CONCURRENT_NAMESPACE_LISTS, WatchBatch, WatchKey, WatchManager,
};
