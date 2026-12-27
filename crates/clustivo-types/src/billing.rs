//! Local Cloud Billing CSV importer and cost reconciliation DTOs (`P2-2`).
//!
//! Pure Layer 0 data structures — zero cloud API, network, or filesystem dependencies.

use serde::{Deserialize, Serialize};

use crate::config::LocalPricingConfig;
use crate::identity::ClusterId;

/// Supported local cloud billing CSV export formats (`P2-2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingProviderKind {
    #[default]
    AutoDetect,
    AwsCur,
    GcpBilling,
    AzureCost,
    Generic,
}

/// Compute capacity/pricing tier extracted from billing CSV (`P2-2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingCapacityType {
    #[default]
    OnDemand,
    Spot,
    ReservedOrSavingsPlan,
    Unknown,
}

/// Cost attribution provenance tag shown clearly in `:capacity` (`P2-2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostAttributionSource {
    #[default]
    EstimatedStaticPricing,
    OpenCostLive,
    ReconciledLocalCsv,
}

/// Effective post-discount hourly unit rate derived from local billing CSV (`P2-2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BillingEffectiveRate {
    pub provider: BillingProviderKind,
    pub region: String,
    pub instance_type: String,
    pub capacity_type: BillingCapacityType,
    pub effective_hourly_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_hourly_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_discount_pct: Option<f64>,
    pub total_usage_hours: f64,
    pub total_billed_usd: f64,
    pub row_count: u64,
}

/// Per-namespace reconciliation comparing actual CSV billed spend vs Clustivo static estimate (`P2-2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BillingNamespaceReconciliationRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_match: Option<String>,
    pub namespace: String,
    pub billed_usd: f64,
    pub estimated_usd: f64,
    pub variance_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variance_pct: Option<f64>,
    pub attribution_source: CostAttributionSource,
    pub matched_in_cluster: bool,
    pub row_count: u64,
}

/// Untagged or orphaned cloud billing spend not mapped to any active cluster/namespace (`P2-2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BillingOrphanSpendEntry {
    /// Classification reason (`"untagged"`, `"unknown_namespace"`, or `"unknown_cluster"`).
    pub reason: String,
    pub service_or_sku: String,
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_type: Option<String>,
    pub billed_usd: f64,
    pub pct_of_total: f64,
    pub row_count: u64,
}

/// Persisted metadata summary of a local Cloud Billing CSV import (`P2-2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BillingImportSummary {
    pub import_id: String,
    pub label: String,
    pub provider: BillingProviderKind,
    pub source_filename: String,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_end: Option<String>,
    pub total_rows_parsed: u64,
    pub skipped_rows: u64,
    pub total_billed_usd: f64,
    pub tagged_billed_usd: f64,
    pub untagged_or_orphan_usd: f64,
    pub imported_at_epoch_ms: i64,
}

/// Full local billing reconciliation report emitted to the UI (`P2-2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BillingReconciliationReport {
    pub summary: BillingImportSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub effective_rates: Vec<BillingEffectiveRate>,
    #[serde(default)]
    pub namespace_rows: Vec<BillingNamespaceReconciliationRow>,
    #[serde(default)]
    pub orphan_spend: Vec<BillingOrphanSpendEntry>,
    /// Suggested calibrated `LocalPricingConfig` derived from actual CSV rates (user opt-in apply).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibrated_pricing: Option<LocalPricingConfig>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Request to import a local Cloud Billing CSV file (`P2-2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingCsvImportRequest {
    pub file_path: String,
    #[serde(default)]
    pub provider_hint: BillingProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
}
