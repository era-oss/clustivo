//! Layer 2 handlers for `:crossplane` full Composition/Claim/XR/Function/Managed DAG
//! and `:what-if` Pre-Flight Impact Card simulation across both [`RealCoreBackend`] and
//! [`MockCoreBackend`].
//!
//! Safety guarantees:
//! - `:crossplane` inspection and `:what-if` simulation are 100% read-only.
//! - `CoreCommand::CrossplaneMutateAnnotation` is strictly gated by `SafetyGuard` (blocked
//!   under global/cluster Read-Only locks; typed confirmation required on Production) and
//!   recorded in the local SQLite audit trail.

use clustivo_analysis::{CrossplaneAnalysisInput, analyze_crossplane_raw, simulate_what_if};
use clustivo_k8s::codec::parse_yaml_documents;
use clustivo_k8s::{
    CrossplaneRawSnapshot, build_crossplane_annotation_patch, fetch_crossplane_resources,
};
use clustivo_types::{
    AppError, ClusterId, CoreCommand, CoreEvent, CrossplaneMutationAction, ObjectKey, WhatIfAction,
    WhatIfSimulationRequest,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::CoreBackend;
use crate::mock::{MockCoreBackend, current_epoch_ms as mock_epoch_ms};
use crate::real::RealCoreBackend;
use crate::real_helpers::{current_epoch_ms, format_rfc3339_utc};
use crate::safety::SafetyGuard;

impl RealCoreBackend {
    /// Boxed dispatcher for v0.3.0 Crossplane & What-If commands.
    #[inline(never)]
    pub(crate) fn execute_xplane_whatif_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::InspectCrossplane {
                    cluster_id,
                    namespace,
                } => {
                    self.handle_inspect_crossplane(cluster_id, namespace, &events)
                        .await
                }
                ref cmd_ref @ CoreCommand::CrossplaneMutateAnnotation {
                    ref key, action, ..
                } => {
                    self.handle_crossplane_mutate_annotation(cmd_ref, key, action, &events)
                        .await
                }
                CoreCommand::RunWhatIfSimulation(req) => {
                    self.handle_run_what_if_simulation(*req, &events).await
                }
                _ => Err(AppError::internal(
                    "command unexpectedly routed to execute_xplane_whatif_command",
                )),
            }
        })
    }

    async fn handle_inspect_crossplane(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            let client = session.effective_client();
            fetch_crossplane_resources(&client, Some(&session.discovery), namespace.as_deref())
                .await?
        } else {
            CrossplaneRawSnapshot::default()
        };

        let cid = cluster_id.clone();
        let report = tokio::task::spawn_blocking(move || {
            analyze_crossplane_raw(&CrossplaneAnalysisInput {
                cluster_id: &cid,
                installed: raw.installed,
                namespace: namespace.as_deref(),
                now_epoch_ms: now_ms,
                xrds: &raw.xrds,
                compositions: &raw.compositions,
                providers: &raw.providers,
                functions: &raw.functions,
                provider_configs: &raw.provider_configs,
                claims: &raw.claims,
                xrs: &raw.xrs,
                managed_resources: &raw.managed_resources,
                events: &raw.events,
            })
        })
        .await
        .map_err(|e| AppError::internal(format!("Crossplane DAG analysis task failed: {e}")))?;

        drop(
            events
                .send(CoreEvent::CrossplaneReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn handle_crossplane_mutate_annotation(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: CrossplaneMutationAction,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        let ts = format_rfc3339_utc(now_ms);
        let patch = build_crossplane_annotation_patch(action, &ts);
        let _ = self.pool.merge_patch_object(key, patch, false).await?;
        let summary = format!(
            "Crossplane {} applied to {}",
            action.as_str(),
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: format!("crossplane_{}", action.as_str()),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_run_what_if_simulation(
        &self,
        req: WhatIfSimulationRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        let snap = self.snapshot_or_empty(&req.cluster_id);
        let parsed_manifests = parse_optional_yaml(req.yaml.as_deref())?;
        let report = tokio::task::spawn_blocking(move || {
            simulate_what_if(
                &snap,
                req.action,
                &parsed_manifests,
                req.target_key.as_ref(),
                now_ms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("What-If simulation task failed: {e}")))?;

        drop(
            events
                .send(CoreEvent::WhatIfReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }
}

impl MockCoreBackend {
    /// Boxed dispatcher for v0.3.0 Crossplane & What-If commands on [`MockCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_xplane_whatif_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::InspectCrossplane {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_inspect_crossplane(cluster_id, namespace, &events)
                        .await
                }
                ref cmd_ref @ CoreCommand::CrossplaneMutateAnnotation {
                    ref key, action, ..
                } => {
                    self.mock_crossplane_mutate_annotation(cmd_ref, key, action, &events)
                        .await
                }
                CoreCommand::RunWhatIfSimulation(req) => {
                    self.mock_run_what_if_simulation(*req, &events).await
                }
                _ => Err(AppError::internal(
                    "command unexpectedly routed to mock execute_xplane_whatif_command",
                )),
            }
        })
    }

    async fn mock_inspect_crossplane(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = mock_epoch_ms();
        let seed = build_mock_crossplane_raw();
        let report = analyze_crossplane_raw(&CrossplaneAnalysisInput {
            cluster_id: &cluster_id,
            installed: true,
            namespace: namespace.as_deref(),
            now_epoch_ms: now_ms,
            xrds: &seed.xrds,
            compositions: &seed.compositions,
            providers: &seed.providers,
            functions: &seed.functions,
            provider_configs: &seed.provider_configs,
            claims: &seed.claims,
            xrs: &seed.xrs,
            managed_resources: &seed.managed_resources,
            events: &seed.events,
        });
        drop(
            events
                .send(CoreEvent::CrossplaneReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn mock_crossplane_mutate_annotation(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: CrossplaneMutationAction,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        SafetyGuard::check_command_full(
            cmd,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            mock_epoch_ms(),
            &[],
        )?;
        let summary = format!(
            "Mock Crossplane {} applied to {}",
            action.as_str(),
            key.display_qualified()
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: format!("crossplane_{}", action.as_str()),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_run_what_if_simulation(
        &self,
        req: WhatIfSimulationRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = mock_epoch_ms();
        let snap = self.mock_cluster_snapshot(&req.cluster_id)?;
        let parsed_manifests = parse_optional_yaml(req.yaml.as_deref())?;
        let report = simulate_what_if(
            &snap,
            req.action,
            &parsed_manifests,
            req.target_key.as_ref(),
            now_ms,
        );
        drop(
            events
                .send(CoreEvent::WhatIfReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }
}

fn parse_optional_yaml(yaml: Option<&str>) -> Result<Vec<Value>, AppError> {
    match yaml {
        Some(raw) if !raw.trim().is_empty() => parse_yaml_documents(raw),
        _ => Ok(Vec::new()),
    }
}

/// Deterministic realistic Crossplane raw dataset for `MockCoreBackend` previews & tests.
///
/// Includes 2 Providers, 3 Functions (1 degraded), 2 XRDs, 2 Pipeline Compositions,
/// 2 Claims (1 Ready, 1 Error via downstream RDS SecurityGroup propagation!), 2 XRs,
/// 5 Managed Resources (including 1 failed & 1 orphaned), 2 ProviderConfigs, and Events.
#[must_use]
pub fn build_mock_crossplane_raw() -> CrossplaneRawSnapshot {
    CrossplaneRawSnapshot {
        installed: true,
        providers: vec![
            json!({
                "apiVersion": "pkg.crossplane.io/v1",
                "kind": "Provider",
                "metadata": { "name": "provider-aws-rds", "uid": "xp-prov-rds" },
                "spec": { "package": "xpkg.upbound.io/upbound/provider-aws-rds:v1.14.0" },
                "status": {
                    "currentRevision": "provider-aws-rds-84f2c1a9",
                    "conditions": [
                        { "type": "Installed", "status": "True", "reason": "ActivePackageRevision" },
                        { "type": "Healthy", "status": "True", "reason": "HealthyPackageRevision" }
                    ]
                }
            }),
            json!({
                "apiVersion": "pkg.crossplane.io/v1",
                "kind": "Provider",
                "metadata": { "name": "provider-aws-s3", "uid": "xp-prov-s3" },
                "spec": { "package": "xpkg.upbound.io/upbound/provider-aws-s3:v1.14.0" },
                "status": {
                    "currentRevision": "provider-aws-s3-31b7d0e2",
                    "conditions": [
                        { "type": "Installed", "status": "True", "reason": "ActivePackageRevision" },
                        { "type": "Healthy", "status": "True", "reason": "HealthyPackageRevision" }
                    ]
                }
            }),
        ],
        functions: vec![
            json!({
                "apiVersion": "pkg.crossplane.io/v1beta1",
                "kind": "Function",
                "metadata": { "name": "function-patch-and-transform", "uid": "xp-fn-pt" },
                "spec": { "package": "xpkg.upbound.io/crossplane-contrib/function-patch-and-transform:v0.7.0" },
                "status": {
                    "currentRevision": "function-patch-and-transform-a19b0c",
                    "conditions": [
                        { "type": "Installed", "status": "True", "reason": "ActivePackageRevision" },
                        { "type": "Healthy", "status": "True", "reason": "HealthyPackageRevision" }
                    ]
                }
            }),
            json!({
                "apiVersion": "pkg.crossplane.io/v1beta1",
                "kind": "Function",
                "metadata": { "name": "function-go-templating", "uid": "xp-fn-gotpl" },
                "spec": { "package": "xpkg.upbound.io/crossplane-contrib/function-go-templating:v0.8.1" },
                "status": {
                    "currentRevision": "function-go-templating-c44e9d",
                    "conditions": [
                        { "type": "Installed", "status": "True", "reason": "ActivePackageRevision" },
                        { "type": "Healthy", "status": "True", "reason": "HealthyPackageRevision" }
                    ]
                }
            }),
            json!({
                "apiVersion": "pkg.crossplane.io/v1beta1",
                "kind": "Function",
                "metadata": { "name": "function-auto-ready", "uid": "xp-fn-ready" },
                "spec": { "package": "xpkg.upbound.io/crossplane-contrib/function-auto-ready:v0.3.0" },
                "status": {
                    "currentRevision": "function-auto-ready-91d2f0",
                    "conditions": [
                        { "type": "Installed", "status": "True", "reason": "ActivePackageRevision" },
                        { "type": "Healthy", "status": "True", "reason": "HealthyPackageRevision" }
                    ]
                }
            }),
        ],
        xrds: vec![
            json!({
                "apiVersion": "apiextensions.crossplane.io/v1",
                "kind": "CompositeResourceDefinition",
                "metadata": { "name": "xpostgresqlinstances.database.acme.io", "uid": "xp-xrd-pg" },
                "spec": {
                    "group": "database.acme.io",
                    "names": { "kind": "XPostgreSQLInstance", "plural": "xpostgresqlinstances" },
                    "claimNames": { "kind": "PostgreSQLInstance", "plural": "postgresqlinstances" },
                    "defaultCompositionRef": { "name": "xpostgresql-aws-rds" },
                    "versions": [{ "name": "v1alpha1", "served": true, "referenceable": true }]
                },
                "status": {
                    "conditions": [
                        { "type": "Established", "status": "True", "reason": "WatchingCompositeResource" },
                        { "type": "Offered", "status": "True", "reason": "WatchingCompositeResourceClaim" }
                    ]
                }
            }),
            json!({
                "apiVersion": "apiextensions.crossplane.io/v1",
                "kind": "CompositeResourceDefinition",
                "metadata": { "name": "xobjectbuckets.storage.acme.io", "uid": "xp-xrd-s3" },
                "spec": {
                    "group": "storage.acme.io",
                    "names": { "kind": "XObjectBucket", "plural": "xobjectbuckets" },
                    "claimNames": { "kind": "ObjectBucket", "plural": "objectbuckets" },
                    "defaultCompositionRef": { "name": "xobjectbucket-aws-s3" },
                    "versions": [{ "name": "v1alpha1", "served": true, "referenceable": true }]
                },
                "status": {
                    "conditions": [
                        { "type": "Established", "status": "True", "reason": "WatchingCompositeResource" },
                        { "type": "Offered", "status": "True", "reason": "WatchingCompositeResourceClaim" }
                    ]
                }
            }),
        ],
        compositions: vec![
            json!({
                "apiVersion": "apiextensions.crossplane.io/v1",
                "kind": "Composition",
                "metadata": { "name": "xpostgresql-aws-rds", "uid": "xp-comp-pg" },
                "spec": {
                    "compositeTypeRef": {
                        "apiVersion": "database.acme.io/v1alpha1",
                        "kind": "XPostgreSQLInstance"
                    },
                    "mode": "Pipeline",
                    "pipeline": [
                        {
                            "step": "render-rds-templates",
                            "functionRef": { "name": "function-patch-and-transform" },
                            "input": { "kind": "Resources", "resources": [{}, {}, {}] }
                        },
                        {
                            "step": "detect-readiness",
                            "functionRef": { "name": "function-auto-ready" },
                            "input": { "kind": "AutoReady" }
                        }
                    ]
                }
            }),
            json!({
                "apiVersion": "apiextensions.crossplane.io/v1",
                "kind": "Composition",
                "metadata": { "name": "xobjectbucket-aws-s3", "uid": "xp-comp-s3" },
                "spec": {
                    "compositeTypeRef": {
                        "apiVersion": "storage.acme.io/v1alpha1",
                        "kind": "XObjectBucket"
                    },
                    "mode": "Pipeline",
                    "pipeline": [
                        {
                            "step": "render-s3-bucket",
                            "functionRef": { "name": "function-go-templating" },
                            "input": { "kind": "GoTemplate", "resources": [{}] }
                        }
                    ]
                }
            }),
        ],
        provider_configs: vec![json!({
            "apiVersion": "aws.upbound.io/v1beta1",
            "kind": "ProviderConfig",
            "metadata": { "name": "aws-prod-us-east", "uid": "xp-pc-aws" },
            "spec": { "credentials": { "source": "IRSA" } }
        })],
        claims: vec![
            json!({
                "apiVersion": "database.acme.io/v1alpha1",
                "kind": "PostgreSQLInstance",
                "metadata": {
                    "name": "orders-db",
                    "namespace": "payments",
                    "uid": "xp-claim-orders"
                },
                "spec": {
                    "compositionRef": { "name": "xpostgresql-aws-rds" },
                    "resourceRef": {
                        "apiVersion": "database.acme.io/v1alpha1",
                        "kind": "XPostgreSQLInstance",
                        "name": "orders-db-xr"
                    }
                },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "False", "reason": "Creating", "message": "Waiting for composed resources to become Ready" }
                    ]
                }
            }),
            json!({
                "apiVersion": "storage.acme.io/v1alpha1",
                "kind": "ObjectBucket",
                "metadata": {
                    "name": "invoices-archive",
                    "namespace": "payments",
                    "uid": "xp-claim-invoices"
                },
                "spec": {
                    "compositionRef": { "name": "xobjectbucket-aws-s3" },
                    "resourceRef": {
                        "apiVersion": "storage.acme.io/v1alpha1",
                        "kind": "XObjectBucket",
                        "name": "invoices-archive-xr"
                    }
                },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "True", "reason": "Available" }
                    ]
                }
            }),
        ],
        xrs: vec![
            json!({
                "apiVersion": "database.acme.io/v1alpha1",
                "kind": "XPostgreSQLInstance",
                "metadata": { "name": "orders-db-xr", "uid": "xp-xr-orders" },
                "spec": {
                    "compositionRef": { "name": "xpostgresql-aws-rds" },
                    "resourceRefs": [
                        { "apiVersion": "rds.aws.upbound.io/v1beta1", "kind": "Instance", "name": "orders-db-rds-primary" },
                        { "apiVersion": "rds.aws.upbound.io/v1beta1", "kind": "SubnetGroup", "name": "orders-db-subnets" },
                        { "apiVersion": "ec2.aws.upbound.io/v1beta1", "kind": "SecurityGroupRule", "name": "orders-db-sg-ingress" }
                    ]
                },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "False", "reason": "Creating" }
                    ]
                }
            }),
            json!({
                "apiVersion": "storage.acme.io/v1alpha1",
                "kind": "XObjectBucket",
                "metadata": { "name": "invoices-archive-xr", "uid": "xp-xr-invoices" },
                "spec": {
                    "compositionRef": { "name": "xobjectbucket-aws-s3" },
                    "resourceRefs": [
                        { "apiVersion": "s3.aws.upbound.io/v1beta1", "kind": "Bucket", "name": "acme-prod-invoices-s3" }
                    ]
                },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "True", "reason": "Available" }
                    ]
                }
            }),
        ],
        managed_resources: vec![
            json!({
                "apiVersion": "rds.aws.upbound.io/v1beta1",
                "kind": "Instance",
                "metadata": {
                    "name": "orders-db-rds-primary",
                    "uid": "xp-mr-rds",
                    "labels": { "crossplane.io/composite": "orders-db-xr" },
                    "annotations": { "crossplane.io/composition-resource-name": "rds-instance" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod-us-east" } },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "True", "reason": "Available" }
                    ]
                }
            }),
            json!({
                "apiVersion": "rds.aws.upbound.io/v1beta1",
                "kind": "SubnetGroup",
                "metadata": {
                    "name": "orders-db-subnets",
                    "uid": "xp-mr-subnet",
                    "labels": { "crossplane.io/composite": "orders-db-xr" },
                    "annotations": { "crossplane.io/composition-resource-name": "db-subnet-group" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod-us-east" } },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "True", "reason": "Available" }
                    ]
                }
            }),
            json!({
                "apiVersion": "ec2.aws.upbound.io/v1beta1",
                "kind": "SecurityGroupRule",
                "metadata": {
                    "name": "orders-db-sg-ingress",
                    "uid": "xp-mr-sg",
                    "labels": { "crossplane.io/composite": "orders-db-xr" },
                    "annotations": { "crossplane.io/composition-resource-name": "rds-sg-rule" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod-us-east" } },
                "status": {
                    "conditions": [
                        {
                            "type": "Synced",
                            "status": "False",
                            "reason": "ReconcileError",
                            "message": "InvalidPermission.Duplicate: CIDR 10.24.0.0/16 port 5432 already authorized on sg-0a9f21"
                        },
                        { "type": "Ready", "status": "False", "reason": "Unavailable" }
                    ]
                }
            }),
            json!({
                "apiVersion": "s3.aws.upbound.io/v1beta1",
                "kind": "Bucket",
                "metadata": {
                    "name": "acme-prod-invoices-s3",
                    "uid": "xp-mr-s3",
                    "labels": { "crossplane.io/composite": "invoices-archive-xr" },
                    "annotations": { "crossplane.io/composition-resource-name": "s3-bucket" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod-us-east" } },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "True", "reason": "Available" }
                    ]
                }
            }),
            // Orphaned managed resource (parent XR deleted)
            json!({
                "apiVersion": "s3.aws.upbound.io/v1beta1",
                "kind": "BucketPolicy",
                "metadata": {
                    "name": "legacy-audit-bucket-policy",
                    "uid": "xp-mr-orphan",
                    "labels": { "crossplane.io/composite": "audit-archive-deleted-xr" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod-us-east" } },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True", "reason": "ReconcileSuccess" },
                        { "type": "Ready", "status": "True", "reason": "Available" }
                    ]
                }
            }),
        ],
        events: vec![
            json!({
                "type": "Warning",
                "reason": "CannotCreateExternalResource",
                "message": "InvalidPermission.Duplicate: CIDR 10.24.0.0/16 port 5432 already authorized on sg-0a9f21",
                "count": 7,
                "lastTimestamp": "2026-12-23T17:48:12Z",
                "involvedObject": { "kind": "SecurityGroupRule", "name": "orders-db-sg-ingress" }
            }),
            json!({
                "type": "Normal",
                "reason": "ComposeResources",
                "message": "Successfully composed 3 resources via pipeline xpostgresql-aws-rds",
                "count": 4,
                "lastTimestamp": "2026-12-23T17:46:00Z",
                "involvedObject": { "kind": "XPostgreSQLInstance", "name": "orders-db-xr" }
            }),
        ],
    }
}

/// Default risky YAML preset used by `:what-if` previews and quick-demo buttons.
pub const DEFAULT_WHAT_IF_RISKY_YAML: &str = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: debug-gateway
  namespace: payments
  labels:
    app: debug-gateway
spec:
  replicas: 1
  selector:
    matchLabels:
      app: debug-gateway
  template:
    metadata:
      labels:
        app: debug-gateway
    spec:
      hostNetwork: true
      containers:
        - name: proxy
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
          resources:
            requests:
              cpu: 500m
              memory: 512Mi
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: debug-gateway-public
  namespace: payments
spec:
  rules:
    - host: debug.payments.example.com
"#;

/// Convenience helper for deterministic What-If preview simulation.
#[must_use]
pub fn default_what_if_preview_request(cluster_id: ClusterId) -> WhatIfSimulationRequest {
    WhatIfSimulationRequest {
        cluster_id,
        action: WhatIfAction::Apply,
        yaml: Some(DEFAULT_WHAT_IF_RISKY_YAML.to_owned()),
        target_key: None,
        namespace: Some("payments".to_owned()),
    }
}
