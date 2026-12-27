//! Signed WASM extension catalog DTOs (`P2-1`).
//!
//! Pure Layer 0 data structures — zero network, filesystem, or crypto dependencies.

use serde::{Deserialize, Serialize};

const fn default_true() -> bool {
    true
}

/// Kind of configured WASM extension catalog source (`P2-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WasmCatalogSourceKind {
    /// Local catalog JSON file (`catalog.json` + sibling `.minisig`) or directory containing them.
    /// Permitted even when `AppConfig.air_gapped == true`.
    LocalPath { path: String },
    /// User-configured HTTPS catalog manifest URL (`https://...` ONLY).
    /// Strictly blocked by `SafetyGuard::check_network_egress` when `air_gapped == true`.
    HttpsUrl { url: String },
}

impl Default for WasmCatalogSourceKind {
    fn default() -> Self {
        Self::LocalPath {
            path: String::new(),
        }
    }
}

/// Persisted user-configured signed WASM catalog source (`P2-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCatalogSource {
    pub id: String,
    pub name: String,
    pub source: WasmCatalogSourceKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for WasmCatalogSource {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            source: WasmCatalogSourceKind::default(),
            enabled: true,
        }
    }
}

/// Pinned trusted publisher Ed25519/Minisign public key metadata (`P2-1`).
///
/// Public key material ONLY — private keys are NEVER stored in Clustivo.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedWasmPublisherKey {
    pub key_id_hex: String,
    pub label: String,
    /// Canonical single-line Minisign public key (`RW...`).
    pub minisign_pubkey: String,
    #[serde(default)]
    pub added_at_epoch_ms: i64,
}

/// Single verified catalog entry from a signed `catalog.json` manifest (`P2-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCatalogEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub abi_version: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Relative path (for local catalog) or HTTPS URL (for remote catalog) to `.tar.gz`/`.zip`/`.wasm`.
    pub artifact_location: String,
    /// Required lowercase 64-hex SHA-256 of the downloaded/local artifact package or `.wasm`.
    pub artifact_sha256: String,
    /// Required lowercase 64-hex SHA-256 of the inner `.wasm` entrypoint binary.
    pub wasm_sha256: String,
    /// Inline 4-line `.minisig` text (optional if `wasm_minisig_location` is supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_minisig: Option<String>,
    /// Relative path / HTTPS URL to `<artifact>.minisig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_minisig_location: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_clustivo_version: Option<String>,
    /// Derived at load time (not trusted from JSON alone): ID of source catalog + verified key ID.
    #[serde(default)]
    pub catalog_source_id: String,
    #[serde(default)]
    pub verified_publisher_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
}

/// Verified catalog snapshot returned after refreshing a configured catalog source (`P2-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCatalogSnapshot {
    pub source_id: String,
    pub source_name: String,
    pub is_local: bool,
    pub catalog_version: u32,
    pub verified_publisher_key_id: String,
    pub verified_publisher_label: String,
    pub catalog_sha256: String,
    #[serde(default)]
    pub entries: Vec<WasmCatalogEntry>,
    pub refreshed_at_epoch_ms: i64,
}

/// Request to install a verified extension directly from a signed catalog (`P2-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCatalogInstallRequest {
    pub source_id: String,
    pub extension_id: String,
    #[serde(default)]
    pub enable_after_install: bool,
}
