//! Fast RBAC discovery: 1-SSAR cluster-admin shortcut, per-namespace `SelfSubjectRulesReview`,
//! and LRU-cached (60s TTL) `SelfSubjectAccessReview` queries.

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use clustivo_types::{AppError, ErrorKind, ImpersonationSpec, RbacEffectiveSummary};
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
    name: Option<String>,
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
            .check_access_or_forbidden(client, "*", "*", "*", "", None)
            .await?;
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

        let target_ns = namespace.unwrap_or_else(|| client.default_namespace());
        let ssrr_result = run_ssrr(client, target_ns).await;

        let summary = match ssrr_result {
            Ok((rules, incomplete)) if !incomplete => {
                let can_list_namespaces = self
                    .check_access_or_forbidden(client, "list", "", "namespaces", "", None)
                    .await?;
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
                // Transient transport/503 errors propagate rather than caching a fabricated all-denied summary.
                let can_list_namespaces = self
                    .check_access_or_forbidden(client, "list", "", "namespaces", "", None)
                    .await?;
                let can_read_secrets = self
                    .check_access_or_forbidden(client, "get", "", "secrets", "", Some(target_ns))
                    .await?;
                let can_exec_pods = self
                    .check_access_or_forbidden(
                        client,
                        "create",
                        "",
                        "pods",
                        "exec",
                        Some(target_ns),
                    )
                    .await?;
                let can_port_forward = self
                    .check_access_or_forbidden(
                        client,
                        "create",
                        "",
                        "pods",
                        "portforward",
                        Some(target_ns),
                    )
                    .await?;
                let can_mutate_workloads = self
                    .check_access_or_forbidden(
                        client,
                        "patch",
                        "apps",
                        "deployments",
                        "",
                        Some(target_ns),
                    )
                    .await?;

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

    async fn check_access_or_forbidden(
        &self,
        client: &Client,
        verb: &str,
        group: &str,
        resource: &str,
        subresource: &str,
        namespace: Option<&str>,
    ) -> Result<bool, AppError> {
        match self
            .check_access(client, verb, group, resource, subresource, namespace)
            .await
        {
            Ok(allowed) => Ok(allowed),
            Err(err) if err.kind == ErrorKind::Forbidden => Ok(false),
            Err(err) => Err(err),
        }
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
        self.check_access_named(client, verb, group, resource, subresource, namespace, None)
            .await
    }

    /// Runs (or serves from the 60s LRU cache) a targeted `SelfSubjectAccessReview` optionally
    /// scoped to a specific resource `name`.
    #[allow(clippy::too_many_arguments)]
    pub async fn check_access_named(
        &self,
        client: &Client,
        verb: &str,
        group: &str,
        resource: &str,
        subresource: &str,
        namespace: Option<&str>,
        name: Option<&str>,
    ) -> Result<bool, AppError> {
        let key = SsarCacheKey {
            verb: verb.to_owned(),
            group: group.to_owned(),
            resource: resource.to_owned(),
            subresource: subresource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.map(str::to_owned),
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
                    name: name.map(str::to_owned),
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

    /// Preflight RBAC check verifying whether the authentic caller (`base_client`) is authorized
    /// to impersonate `spec` (`P0-1`). Always executes fresh (uncached) SSAR requests against
    /// `base_client`, never an impersonated client, so revocations take effect immediately.
    pub async fn check_impersonate_permission(
        &self,
        base_client: &Client,
        spec: &ImpersonationSpec,
    ) -> Result<bool, AppError> {
        let user = spec.user.trim();
        if user.is_empty() {
            return Err(AppError::validation("impersonation user must not be empty"));
        }

        let user_allowed = if let Some(rest) = user.strip_prefix("system:serviceaccount:")
            && let Some((ns, sa)) = rest.split_once(':')
            && !ns.is_empty()
            && !sa.is_empty()
        {
            run_ssar_uncached(
                base_client,
                "impersonate",
                "",
                "serviceaccounts",
                "",
                Some(ns),
                Some(sa),
            )
            .await?
        } else {
            run_ssar_uncached(
                base_client,
                "impersonate",
                "",
                "users",
                "",
                None,
                Some(user),
            )
            .await?
        };
        if !user_allowed {
            return Ok(false);
        }

        for group in &spec.groups {
            let trimmed = group.trim();
            if trimmed.is_empty() {
                continue;
            }
            let allowed = run_ssar_uncached(
                base_client,
                "impersonate",
                "",
                "groups",
                "",
                None,
                Some(trimmed),
            )
            .await?;
            if !allowed {
                return Ok(false);
            }
        }

        if let Some(uid) = spec.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let allowed =
                run_ssar_uncached(base_client, "impersonate", "", "uids", "", None, Some(uid))
                    .await?;
            if !allowed {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Clears all cached SSAR and SSRR decisions (alias for [`Self::invalidate_all`]).
    pub fn clear_cache(&self) {
        self.invalidate_all();
    }

    /// Clears all cached SSAR and SSRR decisions (e.g., after re-authentication or impersonation).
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

async fn run_ssar_uncached(
    client: &Client,
    verb: &str,
    group: &str,
    resource: &str,
    subresource: &str,
    namespace: Option<&str>,
    name: Option<&str>,
) -> Result<bool, AppError> {
    let review = SelfSubjectAccessReview {
        metadata: Default::default(),
        spec: SelfSubjectAccessReviewSpec {
            non_resource_attributes: None,
            resource_attributes: Some(ResourceAttributes {
                group: Some(group.to_owned()),
                name: name.map(str::to_owned),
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
    match api.create(&PostParams::default(), &review).await {
        Ok(resp) => Ok(resp.status.is_some_and(|st| st.allowed)),
        Err(err) => {
            let mapped = map_kube_error("SelfSubjectAccessReview", &err);
            if mapped.kind == ErrorKind::Forbidden {
                Ok(false)
            } else {
                Err(mapped)
            }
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
        if rule
            .resource_names
            .as_ref()
            .is_some_and(|names| !names.is_empty())
        {
            return false;
        }
        let verb_match = rule.verbs.iter().any(|v| v == "*" || v == verb);
        let group_match = rule
            .api_groups
            .as_ref()
            .is_some_and(|groups| groups.iter().any(|g| g == "*" || g == group));
        let resource_match = rule.resources.as_ref().is_some_and(|resources| {
            resources.iter().any(|r| {
                r == "*"
                    || r == resource
                    || resource
                        .split_once('/')
                        .is_some_and(|(parent, _)| r == &format!("{parent}/*"))
            })
        });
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

    #[test]
    fn rules_allow_rejects_resource_names_and_matches_wildcard_subresources() {
        // DOM-15: rules scoped to specific resourceNames must not grant namespace-wide capability.
        let restricted = vec![ResourceRule {
            api_groups: Some(vec!["".to_owned()]),
            resources: Some(vec!["secrets".to_owned()]),
            verbs: vec!["get".to_owned()],
            resource_names: Some(vec!["only-one".to_owned()]),
        }];
        assert!(!rules_allow(&restricted, "get", "", "secrets"));

        // DOM-15: wildcard subresource `pods/*` authorizes `pods/exec` and `pods/portforward`.
        let subresource_wildcard = vec![ResourceRule {
            api_groups: Some(vec!["".to_owned()]),
            resources: Some(vec!["pods/*".to_owned()]),
            verbs: vec!["create".to_owned()],
            resource_names: None,
        }];
        assert!(rules_allow(
            &subresource_wildcard,
            "create",
            "",
            "pods/exec"
        ));
        assert!(rules_allow(
            &subresource_wildcard,
            "create",
            "",
            "pods/portforward"
        ));
        assert!(!rules_allow(&subresource_wildcard, "create", "", "pods"));
    }

    #[tokio::test]
    async fn evaluate_effective_does_not_cache_transient_503_errors() {
        // DOM-15: transient HTTP 503 must return Err and NOT cache an all-denied summary.
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();
        let evaluator = RbacEvaluator::default();

        server.set_path_status_override(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            Some(503),
        );
        let err = evaluator
            .evaluate_effective(&client, Some("default"))
            .await
            .expect_err("HTTP 503 must fail instead of fabricating all-denied summary");
        assert_ne!(err.kind, ErrorKind::Forbidden);

        // Once 503 clears, subsequent evaluation succeeds (not stuck on cached denied summary).
        server.set_path_status_override(
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            None,
        );
        let ok = evaluator
            .evaluate_effective(&client, Some("default"))
            .await
            .unwrap();
        assert!(ok.is_cluster_admin);
        server.shutdown();
    }
}
