//! Pure DTOs for the Pre-Flight "What-If" Impact Card simulation engine (`:what-if`).
//!
//! Zero async runtime, zero I/O, zero UI dependencies.

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};

/// Simulated mutation action evaluated purely in memory before touching the cluster.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WhatIfAction {
    #[default]
    Apply,
    Scale {
        replicas: i32,
    },
    Delete,
}

impl WhatIfAction {
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Apply => "Apply",
            Self::Scale { .. } => "Scale",
            Self::Delete => "Delete",
        }
    }
}

/// Overall or per-dimension severity verdict for a Pre-Flight What-If simulation.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WhatIfVerdict {
    #[default]
    Safe,
    Caution,
    HighRisk,
    Blocked,
}

impl WhatIfVerdict {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Safe => "SAFE",
            Self::Caution => "CAUTION",
            Self::HighRisk => "HIGH RISK",
            Self::Blocked => "BLOCKED",
        }
    }
}

/// The 6 independent analyzer dimensions evaluated in every What-If simulation.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WhatIfDimensionKind {
    #[default]
    BlastRadius,
    AvailabilityPdb,
    NetworkReachability,
    RbacSecurityCompliance,
    CapacityQuota,
    SanitizerQuality,
}

impl WhatIfDimensionKind {
    pub const ALL: &'static [Self] = &[
        Self::BlastRadius,
        Self::AvailabilityPdb,
        Self::NetworkReachability,
        Self::RbacSecurityCompliance,
        Self::CapacityQuota,
        Self::SanitizerQuality,
    ];

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::BlastRadius => "Blast Radius",
            Self::AvailabilityPdb => "PDB & Availability",
            Self::NetworkReachability => "NetworkPolicy Reachability",
            Self::RbacSecurityCompliance => "RBAC / PSA / Compliance",
            Self::CapacityQuota => "Capacity & ResourceQuota",
            Self::SanitizerQuality => "Sanitizer Quality",
        }
    }
}

/// Per-dimension before/after delta card inside [`WhatIfImpactReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatIfDimensionDelta {
    pub dimension: WhatIfDimensionKind,
    pub title: String,
    pub verdict: WhatIfVerdict,
    /// Risk contribution (`0..=100` impact delta; positive means increased risk, negative means improvement).
    pub score_delta: i32,
    pub before_summary: String,
    pub after_summary: String,
    #[serde(default)]
    pub findings: Vec<String>,
    #[serde(default)]
    pub affected_resources: Vec<ObjectKey>,
}

/// Downstream cluster object impacted by the simulated change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatIfAffectedResource {
    pub key: ObjectKey,
    pub impact_kind: String,
    pub detail: String,
    pub severity: WhatIfVerdict,
}

/// Request payload dispatched to `CoreCommand::RunWhatIfSimulation` (100% read-only!).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatIfSimulationRequest {
    pub cluster_id: ClusterId,
    pub action: WhatIfAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_key: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Structured output returned by the Pre-Flight "What-If" Impact Card engine.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WhatIfImpactReport {
    pub cluster_id: ClusterId,
    pub action: WhatIfAction,
    pub target_summary: String,
    /// Weighted aggregate risk score (`0` = zero risk, `100` = blocked / critical).
    pub risk_score: u8,
    pub verdict: WhatIfVerdict,
    /// Breakdown across all 6 analyzer dimensions.
    #[serde(default)]
    pub dimensions: Vec<WhatIfDimensionDelta>,
    #[serde(default)]
    pub affected_downstream: Vec<WhatIfAffectedResource>,
    #[serde(default)]
    pub mitigation_tips: Vec<String>,
    #[serde(default)]
    pub manifest_count: usize,
    #[serde(default)]
    pub sanitizer_score_before: u8,
    #[serde(default)]
    pub sanitizer_score_after: u8,
    #[serde(default)]
    pub compliance_pct_before: f64,
    #[serde(default)]
    pub compliance_pct_after: f64,
    #[serde(default)]
    pub simulated_at_epoch_ms: i64,
}
