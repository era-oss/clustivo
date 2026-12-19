//! Fast RBAC discovery: 1-SSAR cluster-admin shortcut, per-namespace `SelfSubjectRulesReview`,
//! and LRU-cached (60s TTL) `SelfSubjectAccessReview` queries.

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use clustivo_types::{AppError, RbacEffectiveSummary};
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, ResourceRule, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
    SelfSubjectRulesReview, SelfSubjectRulesReviewSpec,
};
use kube::Client;
use kube::api::{Api, PostParams};
use lru::LruCache;

use crate::error::map_kube_error;

const DEFAULT_CACHE_CAPACITY: usize = 256;
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SsarCacheKey {
    verb: String,
    group: String,
    resource: String,
    subresource: String,
    namespace: Option<String>,
}

struct CachedEntry<T> {
    value: T,
    expires_at: Instant,
}

/// Evaluates and caches effective RBAC permissions for the current authenticated Kubernetes user.
pub struct RbacEvaluator {
    ssar_cache: Mutex<LruCache<SsarCacheKey, CachedEntry<bool>>>,
    summary_cache: Mutex<LruCache<Option<String>, CachedEntry<RbacEffectiveSummary>>>,
    ttl: Duration,
}

impl std::fmt::Debug for RbacEvaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RbacEvaluator")
            .field("ttl_secs", &self.ttl.as_secs())
            .finish()
    }
}

impl Default for RbacEvaluator {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_CAPACITY, DEFAULT_CACHE_TTL)
    }
}

impl RbacEvaluator {
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            ssar_cache: Mutex::new(LruCache::new(cap)),
            summary_cache: Mutex::new(LruCache::new(cap)),
            ttl,
        }
    }

    /// Evaluates effective permissions for `namespace`:
    /// 1. Runs a single cluster-scoped `SelfSubjectAccessReview` (`*/*` verb `*`). If allowed,
    ///    immediately returns full cluster-admin permissions in 1 round-trip.
    /// 2. Otherwise runs a single `SelfSubjectRulesReview` for the target namespace (cached 60s),
    ///    falling back to targeted cached `SelfSubjectAccessReview` checks if SSRR is incomplete.
    pub async fn evaluate_effective(
        &self,
        client: &Client,
        namespace: Option<&str>,
    ) -> Result<RbacEffectiveSummary, AppError> {
        let cache_key = namespace.map(str::to_owned);
        if let Some(cached) = self.get_cached_summary(&cache_key) {
            return Ok(cached);
        }

        // Fast-path: 1 cluster-scoped SSAR checking `*/*`.
        let is_admin = self
            .check_access(client, "*", "*", "*", "", None)
            .await
            .unwrap_or(false);
        if is_admin {
            let summary = RbacEffectiveSummary {
                is_cluster_admin: true,
                can_list_namespaces: true,
                can_read_secrets: true,
                can_exec_pods: true,
                can_port_forward: true,
                can_mutate_workloads: true,
                checked_namespace: cache_key.clone(),
                denied_resources: Vec::new(),
            };
            self.put_cached_summary(cache_key, summary.clone());
            return Ok(summary);
        }

        let target_ns = namespace.unwrap_or("default");
        let ssrr_result = run_ssrr(client, target_ns).await;

        let summary = match ssrr_result {
            Ok((rules, incomplete)) if !incomplete => {
                let can_list_namespaces = self
                    .check_access(client, "list", "", "namespaces", "", None)
                    .await
                    .unwrap_or(false);
                let can_read_secrets = rules_allow(&rules, "get", "", "secrets");
                let can_exec_pods = rules_allow(&rules, "create", "", "pods/exec");
                let can_port_forward = rules_allow(&rules, "create", "", "pods/portforward");
                let can_mutate_workloads = rules_allow(&rules, "patch", "apps", "deployments")
                    || rules_allow(&rules, "update", "apps", "deployments");

                let mut denied = Vec::new();
                if !can_list_namespaces {
                    denied.push("namespaces:list".to_owned());
                }
                if !can_read_secrets {
                    denied.push("secrets:get".to_owned());
                }
                if !can_exec_pods {
                    denied.push("pods/exec:create".to_owned());
                }
                if !can_port_forward {
                    denied.push("pods/portforward:create".to_owned());
                }
                if !can_mutate_workloads {
                    denied.push("deployments:patch".to_owned());
                }

                RbacEffectiveSummary {
                    is_cluster_admin: false,
                    can_list_namespaces,
                    can_read_secrets,
                    can_exec_pods,
                    can_port_forward,
                    can_mutate_workloads,
                    checked_namespace: Some(target_ns.to_owned()),
                    denied_resources: denied,
                }
            }
            _ => {
                // Targeted cached SSAR fallback when SSRR is incomplete or unavailable.
                let can_list_namespaces = self
                    .check_access(client, "list", "", "namespaces", "", None)
                    .await
                    .unwrap_or(false);
                let can_read_secrets = self
                    .check_access(client, "get", "", "secrets", "", Some(target_ns))
                    .await
                    .unwrap_or(false);
                let can_exec_pods = self
                    .check_access(client, "create", "", "pods", "exec", Some(target_ns))
                    .await
                    .unwrap_or(false);
                let can_port_forward = self
                    .check_access(client, "create", "", "pods", "portforward", Some(target_ns))
                    .await
                    .unwrap_or(false);
                let can_mutate_workloads = self
                    .check_access(client, "patch", "apps", "deployments", "", Some(target_ns))
                    .await
                    .unwrap_or(false);

                let mut denied = Vec::new();
                if !can_list_namespaces {
                    denied.push("namespaces:list".to_owned());
                }
                if !can_read_secrets {
                    denied.push("secrets:get".to_owned());
                }
                if !can_exec_pods {
                    denied.push("pods/exec:create".to_owned());
                }
                if !can_port_forward {
                    denied.push("pods/portforward:create".to_owned());
                }
                if !can_mutate_workloads {
                    denied.push("deployments:patch".to_owned());
                }

                RbacEffectiveSummary {
                    is_cluster_admin: false,
                    can_list_namespaces,
                    can_read_secrets,
                    can_exec_pods,
                    can_port_forward,
                    can_mutate_workloads,
                    checked_namespace: Some(target_ns.to_owned()),
                    denied_resources: denied,
                }
            }
        };

        self.put_cached_summary(cache_key, summary.clone());
        Ok(summary)
    }

    /// Runs (or serves from the 60s LRU cache) a targeted `SelfSubjectAccessReview`.
    pub async fn check_access(
        &self,
        client: &Client,
        verb: &str,
        group: &str,
        resource: &str,
        subresource: &str,
        namespace: Option<&str>,
    ) -> Result<bool, AppError> {
        let key = SsarCacheKey {
            verb: verb.to_owned(),
            group: group.to_owned(),
            resource: resource.to_owned(),
            subresource: subresource.to_owned(),
            namespace: namespace.map(str::to_owned),
        };

        if let Some(allowed) = self.get_cached_ssar(&key) {
            return Ok(allowed);
        }

        let review = SelfSubjectAccessReview {
            metadata: Default::default(),
            spec: SelfSubjectAccessReviewSpec {
                non_resource_attributes: None,
                resource_attributes: Some(ResourceAttributes {
                    group: Some(group.to_owned()),
                    namespace: namespace.map(str::to_owned),
                    resource: Some(resource.to_owned()),
                    subresource: if subresource.is_empty() {
                        None
                    } else {
                        Some(subresource.to_owned())
                    },
                    verb: Some(verb.to_owned()),
                    ..ResourceAttributes::default()
                }),
            },
            status: None,
        };

        let api: Api<SelfSubjectAccessReview> = Api::all(client.clone());
        let resp = api
            .create(&PostParams::default(), &review)
            .await
            .map_err(|err| map_kube_error("SelfSubjectAccessReview", &err))?;
        let allowed = resp.status.is_some_and(|st| st.allowed);

        self.put_cached_ssar(key, allowed);
        Ok(allowed)
    }

    /// Clears all cached SSAR and SSRR decisions (e.g., after re-authentication).
    pub fn invalidate_all(&self) {
        if let Ok(mut guard) = self.ssar_cache.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.summary_cache.lock() {
            guard.clear();
        }
    }

    fn get_cached_ssar(&self, key: &SsarCacheKey) -> Option<bool> {
        let mut guard = self.ssar_cache.lock().ok()?;
        if let Some(entry) = guard.get(key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.value);
            }
            guard.pop(key);
        }
        None
    }

    fn put_cached_ssar(&self, key: SsarCacheKey, value: bool) {
        if let Ok(mut guard) = self.ssar_cache.lock() {
            guard.put(
                key,
                CachedEntry {
                    value,
                    expires_at: Instant::now() + self.ttl,
                },
            );
        }
    }

    fn get_cached_summary(&self, key: &Option<String>) -> Option<RbacEffectiveSummary> {
        let mut guard = self.summary_cache.lock().ok()?;
        if let Some(entry) = guard.get(key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.value.clone());
            }
            guard.pop(key);
        }
        None
    }

    fn put_cached_summary(&self, key: Option<String>, value: RbacEffectiveSummary) {
        if let Ok(mut guard) = self.summary_cache.lock() {
            guard.put(
                key,
                CachedEntry {
                    value,
                    expires_at: Instant::now() + self.ttl,
                },
            );
        }
    }
}

async fn run_ssrr(client: &Client, namespace: &str) -> Result<(Vec<ResourceRule>, bool), AppError> {
    let review = SelfSubjectRulesReview {
        metadata: Default::default(),
        spec: SelfSubjectRulesReviewSpec {
            namespace: Some(namespace.to_owned()),
        },
        status: None,
    };
    let api: Api<SelfSubjectRulesReview> = Api::all(client.clone());
    let resp = api
        .create(&PostParams::default(), &review)
        .await
        .map_err(|err| map_kube_error("SelfSubjectRulesReview", &err))?;
    let Some(status) = resp.status else {
        return Ok((Vec::new(), true));
    };
    Ok((status.resource_rules, status.incomplete))
}

/// Evaluates whether a list of Kubernetes [`ResourceRule`] entries authorizes `(verb, group, resource)`.
#[must_use]
pub fn rules_allow(rules: &[ResourceRule], verb: &str, group: &str, resource: &str) -> bool {
    rules.iter().any(|rule| {
        let verb_match = rule.verbs.iter().any(|v| v == "*" || v == verb);
        let group_match = rule
            .api_groups
            .as_ref()
            .is_some_and(|groups| groups.iter().any(|g| g == "*" || g == group));
        let resource_match = rule
            .resources
            .as_ref()
            .is_some_and(|resources| resources.iter().any(|r| r == "*" || r == resource));
        verb_match && group_match && resource_match
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_allow_matches_exact_and_wildcards() {
        let rules = vec![
            ResourceRule {
                api_groups: Some(vec!["".to_owned()]),
                resources: Some(vec!["pods".to_owned(), "pods/exec".to_owned()]),
                verbs: vec!["get".to_owned(), "list".to_owned(), "create".to_owned()],
                resource_names: None,
            },
            ResourceRule {
                api_groups: Some(vec!["apps".to_owned()]),
                resources: Some(vec!["*".to_owned()]),
                verbs: vec!["*".to_owned()],
                resource_names: None,
            },
        ];

        assert!(rules_allow(&rules, "create", "", "pods/exec"));
        assert!(!rules_allow(&rules, "get", "", "secrets"));
        assert!(rules_allow(&rules, "patch", "apps", "deployments"));
    }
}
