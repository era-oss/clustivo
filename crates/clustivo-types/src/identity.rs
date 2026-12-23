//! Stable identifiers for clusters, Kubernetes objects, and resource kinds.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Stable slug/hash identifying a `(kubeconfig_path, context_name)` cluster entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ClusterId(pub String);

impl ClusterId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClusterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ClusterId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ClusterId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Kubernetes `metadata.uid` (or synthetic `group/version/kind/ns/name` fallback).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceUid(pub String);

impl ResourceUid {
    #[must_use]
    pub fn new(uid: impl Into<String>) -> Self {
        Self(uid.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ResourceUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ResourceUid {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ResourceUid {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// High-level sidebar/navigation grouping for Kubernetes API resources.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCategory {
    #[default]
    Workloads,
    Networking,
    Storage,
    Config,
    Rbac,
    Cluster,
    Dra,
    Custom,
}

/// Dynamic descriptor for a Kubernetes API resource kind (built-in or CRD).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceKindRef {
    /// API group (`""` for core `v1`, `"apps"`, `"gateway.networking.k8s.io"`, etc.).
    pub group: String,
    /// API version (`"v1"`, `"v1beta1"`, etc.).
    pub version: String,
    /// PascalCase kind (`"Pod"`, `"Deployment"`, `"HTTPRoute"`, etc.).
    pub kind: String,
    /// Lowercase plural resource name (`"pods"`, `"deployments"`, etc.).
    pub plural: String,
    /// Whether objects of this kind belong to a namespace.
    pub namespaced: bool,
    /// Short aliases advertised by API discovery (e.g. `["po"]`, `["deploy"]`).
    #[serde(default)]
    pub short_names: Vec<String>,
    /// Navigation category.
    #[serde(default)]
    pub category: ResourceCategory,
}

impl ResourceKindRef {
    /// Canonical map key `"group/version/kind"` (or `"v1/Pod"` when group is empty -> `"/v1/Pod"`).
    #[must_use]
    pub fn canonical_key(&self) -> String {
        format!("{}/{}/{}", self.group, self.version, self.kind)
    }

    /// Standard Kubernetes `apiVersion` string (`"v1"` or `"apps/v1"`).
    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }

    /// Convenience constructor for built-in core `v1` Pods.
    #[must_use]
    pub fn pod() -> Self {
        Self {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            plural: "pods".to_owned(),
            namespaced: true,
            short_names: vec!["po".to_owned()],
            category: ResourceCategory::Workloads,
        }
    }

    /// Convenience constructor for `apps/v1` Deployments.
    #[must_use]
    pub fn deployment() -> Self {
        Self {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "Deployment".to_owned(),
            plural: "deployments".to_owned(),
            namespaced: true,
            short_names: vec!["deploy".to_owned()],
            category: ResourceCategory::Workloads,
        }
    }

    /// Convenience constructor for core `v1` Nodes.
    #[must_use]
    pub fn node() -> Self {
        Self {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Node".to_owned(),
            plural: "nodes".to_owned(),
            namespaced: false,
            short_names: vec!["no".to_owned()],
            category: ResourceCategory::Cluster,
        }
    }

    /// Convenience constructor for core `v1` Services.
    #[must_use]
    pub fn service() -> Self {
        Self {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Service".to_owned(),
            plural: "services".to_owned(),
            namespaced: true,
            short_names: vec!["svc".to_owned()],
            category: ResourceCategory::Networking,
        }
    }

    /// Convenience constructor for `apps/v1` ReplicaSets.
    #[must_use]
    pub fn replica_set() -> Self {
        Self {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            plural: "replicasets".to_owned(),
            namespaced: true,
            short_names: vec!["rs".to_owned()],
            category: ResourceCategory::Workloads,
        }
    }

    /// Convenience constructor for `apps/v1` StatefulSets.
    #[must_use]
    pub fn stateful_set() -> Self {
        Self {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "StatefulSet".to_owned(),
            plural: "statefulsets".to_owned(),
            namespaced: true,
            short_names: vec!["sts".to_owned()],
            category: ResourceCategory::Workloads,
        }
    }

    /// Convenience constructor for `apps/v1` DaemonSets.
    #[must_use]
    pub fn daemon_set() -> Self {
        Self {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "DaemonSet".to_owned(),
            plural: "daemonsets".to_owned(),
            namespaced: true,
            short_names: vec!["ds".to_owned()],
            category: ResourceCategory::Workloads,
        }
    }

    /// Convenience constructor for core `v1` ConfigMaps.
    #[must_use]
    pub fn config_map() -> Self {
        Self {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            short_names: vec!["cm".to_owned()],
            category: ResourceCategory::Config,
        }
    }

    /// Convenience constructor for core `v1` Secrets.
    #[must_use]
    pub fn secret() -> Self {
        Self {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Config,
        }
    }

    /// Convenience constructor for core `v1` Events.
    #[must_use]
    pub fn event() -> Self {
        Self {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            short_names: vec!["ev".to_owned()],
            category: ResourceCategory::Cluster,
        }
    }
}

/// Namespace filter scope for resource queries and views.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceScope {
    #[default]
    All,
    Named(String),
    Multiple(Vec<String>),
}

impl NamespaceScope {
    #[must_use]
    pub fn matches(&self, ns: Option<&str>) -> bool {
        match self {
            Self::All => true,
            Self::Named(target) => ns == Some(target.as_str()),
            Self::Multiple(list) => ns.is_some_and(|n| list.iter().any(|item| item == n)),
        }
    }
}

/// Globally unique address of a Kubernetes object across multiple connected clusters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectKey {
    pub cluster_id: ClusterId,
    pub kind: ResourceKindRef,
    pub namespace: Option<String>,
    pub name: String,
    pub uid: ResourceUid,
}

impl ObjectKey {
    #[must_use]
    pub fn display_qualified(&self) -> String {
        match &self.namespace {
            Some(ns) if !ns.is_empty() => format!("{ns}/{}", self.name),
            _ => self.name.clone(),
        }
    }
}
