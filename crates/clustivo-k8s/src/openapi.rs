//! Kubernetes `/openapi/v3` (with `/openapi/v2` fallback) schema fetcher and bounded LRU cache
//! returning structured [`OpenApiSchemaDoc`] and [`OpenApiFieldDoc`] trees for YAML/inspector docs
//! and completions (`F-06.7`).

use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clustivo_types::{AppError, ClusterId, OpenApiFieldDoc, OpenApiSchemaDoc};
use http::Request;
use kube::Client;
use lru::LruCache;
use serde_json::Value;

use crate::discovery::split_api_version;
use crate::error::map_kube_error;

/// Default number of parsed `(apiVersion, Kind)` schemas retained per cluster session.
pub const DEFAULT_OPENAPI_CACHE_CAPACITY: usize = 64;
/// Maximum approximate memory budget for cached raw `/openapi/v3` + `/openapi/v2` JSON documents (32 MiB).
pub const DEFAULT_OPENAPI_RAW_DOC_MAX_BYTES: usize = 32 * 1024 * 1024;
const OPENAPI_V3_RAW_DOC_TTL: Duration = Duration::from_secs(300);
const OPENAPI_V2_RAW_DOC_TTL: Duration = Duration::from_secs(60);
/// Maximum number of distinct referenced definitions bundled into [`OpenApiSchemaDoc::raw_schema_json`].
pub const MAX_RAW_SCHEMA_DEFS: usize = 256;
/// Maximum serialized byte size of [`OpenApiSchemaDoc::raw_schema_json`] (512 KiB).
pub const MAX_RAW_SCHEMA_JSON_BYTES: usize = 512 * 1024;
const MAX_SCHEMA_RECURSION_DEPTH: usize = 6;

#[derive(Clone)]
struct CachedRawDoc {
    doc: Arc<Value>,
    approx_bytes: usize,
    expires_at: Instant,
}

struct V3DocCache {
    entries: LruCache<String, CachedRawDoc>,
    total_bytes: usize,
    max_bytes: usize,
}

impl V3DocCache {
    fn new(entry_cap: NonZeroUsize, max_bytes: usize) -> Self {
        Self {
            entries: LruCache::new(entry_cap),
            total_bytes: 0,
            max_bytes,
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn evict_expired(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| now >= entry.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            if let Some(removed) = self.entries.pop(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.approx_bytes);
            }
        }
    }

    fn get(&mut self, key: &str, now: Instant) -> Option<Arc<Value>> {
        self.evict_expired(now);
        self.entries.get(key).map(|e| Arc::clone(&e.doc))
    }

    fn put(&mut self, key: String, doc: Arc<Value>, approx_bytes: usize, now: Instant) {
        self.evict_expired(now);
        if approx_bytes > self.max_bytes {
            return;
        }
        if let Some(prev) = self.entries.pop(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.approx_bytes);
        }
        while self.total_bytes.saturating_add(approx_bytes) > self.max_bytes {
            let Some((_, evicted)) = self.entries.pop_lru() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
        }
        self.total_bytes = self.total_bytes.saturating_add(approx_bytes);
        let entry = CachedRawDoc {
            doc,
            approx_bytes,
            expires_at: now + OPENAPI_V3_RAW_DOC_TTL,
        };
        if let Some((_, evicted)) = self.entries.push(key, entry) {
            self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
        }
    }
}

/// Per-cluster in-memory `/openapi/v3` + `/openapi/v2` schema fetcher and bounded LRU cache.
pub struct OpenApiSchemaCache {
    schemas: Mutex<LruCache<(String, String), OpenApiSchemaDoc>>,
    v3_index: Mutex<Option<Arc<BTreeMap<String, String>>>>,
    v3_docs: Mutex<V3DocCache>,
    v2_doc: Mutex<Option<CachedRawDoc>>,
    max_raw_doc_bytes: usize,
}

impl std::fmt::Debug for OpenApiSchemaCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cached = self.schemas.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("OpenApiSchemaCache")
            .field("cached_schemas", &cached)
            .finish()
    }
}

impl Default for OpenApiSchemaCache {
    fn default() -> Self {
        Self::new(DEFAULT_OPENAPI_CACHE_CAPACITY)
    }
}

impl OpenApiSchemaCache {
    /// Creates a new bounded OpenAPI schema cache holding up to `capacity` GVK schemas.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        let doc_cap = NonZeroUsize::new(8).unwrap_or(NonZeroUsize::MIN);
        Self {
            schemas: Mutex::new(LruCache::new(cap)),
            v3_index: Mutex::new(None),
            v3_docs: Mutex::new(V3DocCache::new(doc_cap, DEFAULT_OPENAPI_RAW_DOC_MAX_BYTES)),
            v2_doc: Mutex::new(None),
            max_raw_doc_bytes: DEFAULT_OPENAPI_RAW_DOC_MAX_BYTES,
        }
    }

    /// Evicts any expired raw OpenAPI v2/v3 source documents to reclaim memory.
    pub fn evict_expired_raw_docs(&self) {
        let now = Instant::now();
        if let Ok(mut g) = self.v3_docs.lock() {
            g.evict_expired(now);
        }
        if let Ok(mut g) = self.v2_doc.lock()
            && g.as_ref().is_some_and(|entry| now >= entry.expires_at)
        {
            *g = None;
        }
    }

    /// Clears all cached schemas and index documents (e.g. after cluster upgrade/re-discovery).
    pub fn clear(&self) {
        if let Ok(mut g) = self.schemas.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.v3_index.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.v3_docs.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.v2_doc.lock() {
            *g = None;
        }
    }

    /// Returns the number of currently cached `(apiVersion, Kind)` schemas.
    #[must_use]
    pub fn cached_count(&self) -> usize {
        self.schemas.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Fetches (or serves from LRU cache) structured OpenAPI schema documentation for
    /// `(api_version, kind)`, trying `/openapi/v3` first and falling back to `/openapi/v2`.
    pub async fn fetch_schema(
        &self,
        client: &Client,
        cluster_id: &ClusterId,
        api_version: &str,
        kind: &str,
    ) -> Result<OpenApiSchemaDoc, AppError> {
        let cache_key = (api_version.to_owned(), kind.to_owned());
        if let Ok(mut guard) = self.schemas.lock()
            && let Some(hit) = guard.get(&cache_key)
        {
            return Ok(hit.clone());
        }

        if let Some(doc) = self
            .try_fetch_v3(client, cluster_id, api_version, kind)
            .await?
        {
            if let Ok(mut guard) = self.schemas.lock() {
                guard.put(cache_key, doc.clone());
            }
            return Ok(doc);
        }

        let v2_doc = self
            .fetch_v2_schema(client, cluster_id, api_version, kind)
            .await?;
        if let Ok(mut guard) = self.schemas.lock() {
            guard.put(cache_key, v2_doc.clone());
        }
        Ok(v2_doc)
    }

    async fn try_fetch_v3(
        &self,
        client: &Client,
        cluster_id: &ClusterId,
        api_version: &str,
        kind: &str,
    ) -> Result<Option<OpenApiSchemaDoc>, AppError> {
        let index = match self.load_or_fetch_v3_index(client).await {
            Ok(idx) => idx,
            Err(_) => return Ok(None),
        };

        let gv_path = group_version_index_key(api_version);
        let Some(server_relative_url) = index.get(&gv_path).cloned() else {
            return Ok(None);
        };

        let now = Instant::now();
        let group_doc: Arc<Value> = if let Ok(mut guard) = self.v3_docs.lock()
            && let Some(cached) = guard.get(&gv_path, now)
        {
            cached
        } else {
            let body = match http_get_json(client, &server_relative_url).await {
                Ok(v) => Arc::new(v),
                Err(_) => return Ok(None),
            };
            let approx_bytes = estimate_value_bytes(&body);
            if let Ok(mut guard) = self.v3_docs.lock() {
                guard.put(gv_path, Arc::clone(&body), approx_bytes, Instant::now());
            }
            body
        };

        Ok(parse_openapi_v3_document(
            cluster_id,
            api_version,
            kind,
            &group_doc,
        ))
    }

    async fn load_or_fetch_v3_index(
        &self,
        client: &Client,
    ) -> Result<Arc<BTreeMap<String, String>>, AppError> {
        if let Ok(guard) = self.v3_index.lock()
            && let Some(existing) = guard.as_ref()
        {
            return Ok(Arc::clone(existing));
        }

        let root = http_get_json(client, "/openapi/v3").await?;
        let mut map = BTreeMap::new();
        if let Some(paths) = root.get("paths").and_then(Value::as_object) {
            for (gv_key, entry) in paths {
                if let Some(rel_url) = entry.get("serverRelativeURL").and_then(Value::as_str) {
                    map.insert(gv_key.clone(), rel_url.to_owned());
                }
            }
        }
        if map.is_empty() {
            return Err(AppError::not_found(
                "/openapi/v3 index contained no group-version paths",
            ));
        }
        let arc_map = Arc::new(map);
        if let Ok(mut guard) = self.v3_index.lock() {
            *guard = Some(Arc::clone(&arc_map));
        }
        Ok(arc_map)
    }

    async fn fetch_v2_schema(
        &self,
        client: &Client,
        cluster_id: &ClusterId,
        api_version: &str,
        kind: &str,
    ) -> Result<OpenApiSchemaDoc, AppError> {
        let now = Instant::now();
        let cached: Option<Arc<Value>> = self.v2_doc.lock().ok().and_then(|mut guard| {
            if guard.as_ref().is_some_and(|e| now >= e.expires_at) {
                *guard = None;
            }
            guard.as_ref().map(|existing| Arc::clone(&existing.doc))
        });
        let doc: Arc<Value> = if let Some(existing) = cached {
            existing
        } else {
            let fetched = Arc::new(http_get_json(client, "/openapi/v2").await?);
            let approx_bytes = estimate_value_bytes(&fetched);
            if approx_bytes <= self.max_raw_doc_bytes
                && let Ok(mut g) = self.v2_doc.lock()
            {
                *g = Some(CachedRawDoc {
                    doc: Arc::clone(&fetched),
                    approx_bytes,
                    expires_at: Instant::now() + OPENAPI_V2_RAW_DOC_TTL,
                });
            }
            fetched
        };

        parse_openapi_v2_document(cluster_id, api_version, kind, &doc).ok_or_else(|| {
            AppError::not_found(format!("OpenAPI schema not found for {api_version} {kind}"))
        })
    }
}

/// Maps a Kubernetes `apiVersion` (`"v1"`, `"apps/v1"`) to its `/openapi/v3` index key
/// (`"api/v1"`, `"apis/apps/v1"`).
#[must_use]
pub fn group_version_index_key(api_version: &str) -> String {
    let (group, version) = split_api_version(api_version);
    if group.is_empty() {
        format!("api/{version}")
    } else {
        format!("apis/{group}/{version}")
    }
}

/// Parses an OpenAPI v3 group-version document (`components.schemas`) for `(api_version, kind)`.
#[must_use]
pub fn parse_openapi_v3_document(
    cluster_id: &ClusterId,
    api_version: &str,
    kind: &str,
    doc: &Value,
) -> Option<OpenApiSchemaDoc> {
    let schemas = doc.pointer("/components/schemas")?.as_object()?;
    extract_schema_from_table(cluster_id, api_version, kind, schemas, "openapi/v3")
}

/// Parses an OpenAPI v2 / Swagger document (`definitions`) for `(api_version, kind)`.
#[must_use]
pub fn parse_openapi_v2_document(
    cluster_id: &ClusterId,
    api_version: &str,
    kind: &str,
    doc: &Value,
) -> Option<OpenApiSchemaDoc> {
    let definitions = doc.get("definitions")?.as_object()?;
    extract_schema_from_table(cluster_id, api_version, kind, definitions, "openapi/v2")
}

fn extract_schema_from_table(
    cluster_id: &ClusterId,
    api_version: &str,
    kind: &str,
    table: &serde_json::Map<String, Value>,
    source_spec: &str,
) -> Option<OpenApiSchemaDoc> {
    let (group, version) = split_api_version(api_version);

    // 1. Prefer exact `x-kubernetes-group-version-kind` match.
    let mut matched: Option<(&String, &Value)> = table.iter().find(|(_, schema)| {
        schema
            .get("x-kubernetes-group-version-kind")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|entry| {
                    entry.get("group").and_then(Value::as_str).unwrap_or("") == group
                        && entry.get("version").and_then(Value::as_str).unwrap_or("") == version
                        && entry.get("kind").and_then(Value::as_str).unwrap_or("") == kind
                })
            })
    });

    // 2. Fallback to schema name suffix `.<Kind>` (preferring group + version match when available).
    if matched.is_none() {
        let suffix = format!(".{kind}");
        let version_hint = format!(".{version}.{kind}");
        let group_tokens: Vec<&str> = group.split('.').filter(|t| !t.is_empty()).collect();
        let group_matches = |name: &str| -> bool {
            if group_tokens.is_empty() {
                return name.contains(".core.");
            }
            group_tokens.iter().all(|tok| name.contains(tok))
        };
        matched = table
            .iter()
            .find(|(name, _)| name.ends_with(&version_hint) && group_matches(name))
            .or_else(|| {
                table
                    .iter()
                    .find(|(name, _)| name.ends_with(&suffix) && group_matches(name))
            })
            .or_else(|| table.iter().find(|(name, _)| name.ends_with(&version_hint)))
            .or_else(|| table.iter().find(|(name, _)| name.ends_with(&suffix)));
    }

    let (schema_name, schema_val) = matched?;
    let description = schema_val
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let mut visited = HashSet::new();
    visited.insert(schema_name.clone());
    let fields = extract_properties(schema_val, table, &mut visited, 0);
    let raw_schema_json =
        build_bounded_raw_schema_json(schema_name, schema_val, table, source_spec);

    Some(OpenApiSchemaDoc {
        cluster_id: cluster_id.clone(),
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        description,
        fields,
        source_spec: source_spec.to_owned(),
        raw_schema_json,
    })
}

/// Builds a self-contained, bounded OpenAPI schema JSON bundle for `schema_name` by copying the
/// root schema node and attaching referenced definitions under `components.schemas` (for
/// `openapi/v3`) or `definitions` (for `openapi/v2`).
///
/// Enforces:
/// - Maximum recursion depth (`MAX_SCHEMA_RECURSION_DEPTH`).
/// - Branch-scoped cycle detection (`visited_refs`: insert on enter, remove on exit) so shared
///   non-cyclic sibling `$ref`s are preserved while true cycles terminate safely.
/// - Hard cap of [`MAX_RAW_SCHEMA_DEFS`] (256) referenced definitions.
/// - Hard cap of [`MAX_RAW_SCHEMA_JSON_BYTES`] (512 KiB) serialized JSON bytes.
fn build_bounded_raw_schema_json(
    schema_name: &str,
    schema_val: &Value,
    table: &serde_json::Map<String, Value>,
    source_spec: &str,
) -> Option<Value> {
    let mut root_obj = match schema_val {
        Value::Object(map) => map.clone(),
        _ => return None,
    };
    // Avoid overwriting an embedded defs table if the root schema itself somehow carries one.
    let base_bytes = serde_json::to_vec(&Value::Object(root_obj.clone()))
        .ok()?
        .len();
    if base_bytes > MAX_RAW_SCHEMA_JSON_BYTES {
        return None;
    }

    let mut collected_defs: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut entry_costs: Vec<(String, usize)> = Vec::new();
    let mut visited_refs: HashSet<String> = HashSet::new();
    let mut min_explored_depth: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let wrapper_overhead = if source_spec == "openapi/v2" {
        br#","definitions":{}"#.len()
    } else {
        br#","components":{"schemas":{}}"#.len()
    };
    let mut running_bytes = base_bytes.saturating_add(wrapper_overhead);

    visited_refs.insert(schema_name.to_owned());
    min_explored_depth.insert(schema_name.to_owned(), 0);
    collect_referenced_defs(
        schema_val,
        table,
        &mut visited_refs,
        &mut min_explored_depth,
        &mut collected_defs,
        &mut entry_costs,
        &mut running_bytes,
        0,
    );
    visited_refs.remove(schema_name);

    if !collected_defs.is_empty() {
        if source_spec == "openapi/v2" {
            root_obj.insert("definitions".to_owned(), Value::Object(collected_defs));
        } else {
            let mut components = serde_json::Map::new();
            components.insert("schemas".to_owned(), Value::Object(collected_defs));
            root_obj.insert("components".to_owned(), Value::Object(components));
        }
    }

    let mut bundle = Value::Object(root_obj);
    // Single serialization check; if overhead pushed the bundle past `MAX_RAW_SCHEMA_JSON_BYTES`,
    // trim definitions from the back using precomputed entry byte costs instead of re-serializing
    // the entire bundle on every loop iteration.
    let initial_len = serialized_len(&bundle)?;
    if initial_len > MAX_RAW_SCHEMA_JSON_BYTES {
        let mut excess = initial_len - MAX_RAW_SCHEMA_JSON_BYTES;
        let defs_map_opt = if source_spec == "openapi/v2" {
            bundle.get_mut("definitions").and_then(Value::as_object_mut)
        } else {
            bundle
                .pointer_mut("/components/schemas")
                .and_then(Value::as_object_mut)
        };
        if let Some(defs_map) = defs_map_opt {
            while excess > 0 {
                let Some((key, cost)) = entry_costs.pop() else {
                    break;
                };
                if defs_map.remove(&key).is_some() {
                    excess = excess.saturating_sub(cost);
                }
            }
        }
    }

    // Drop empty wrapper keys if trimming removed all defs.
    if source_spec == "openapi/v2" {
        if bundle
            .get("definitions")
            .and_then(Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
            && let Some(obj) = bundle.as_object_mut()
        {
            obj.remove("definitions");
        }
    } else if bundle
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .is_some_and(serde_json::Map::is_empty)
        && let Some(obj) = bundle.as_object_mut()
    {
        obj.remove("components");
    }

    serialized_len(&bundle)
        .filter(|&len| len <= MAX_RAW_SCHEMA_JSON_BYTES)
        .map(|_| bundle)
}

fn serialized_len(val: &Value) -> Option<usize> {
    serde_json::to_vec(val).ok().map(|b| b.len())
}

fn estimate_value_bytes(val: &Value) -> usize {
    match val {
        Value::Null => 4,
        Value::Bool(b) => {
            if *b {
                4
            } else {
                5
            }
        }
        Value::Number(_) => 8,
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(arr) => arr.iter().fold(2usize, |acc, item| {
            acc.saturating_add(estimate_value_bytes(item))
                .saturating_add(1)
        }),
        Value::Object(map) => map.iter().fold(2usize, |acc, (k, v)| {
            acc.saturating_add(k.len())
                .saturating_add(estimate_value_bytes(v))
                .saturating_add(4)
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_referenced_defs(
    node: &Value,
    table: &serde_json::Map<String, Value>,
    visited_refs: &mut HashSet<String>,
    min_explored_depth: &mut std::collections::HashMap<String, usize>,
    collected_defs: &mut serde_json::Map<String, Value>,
    entry_costs: &mut Vec<(String, usize)>,
    running_bytes: &mut usize,
    depth: usize,
) {
    if depth >= MAX_SCHEMA_RECURSION_DEPTH {
        return;
    }
    match node {
        Value::Object(map) => {
            if let Some(ref_str) = map.get("$ref").and_then(Value::as_str)
                && let Some(ref_name) = ref_target_name(ref_str)
                && let Some(target) = table.get(ref_name)
                && !visited_refs.contains(ref_name)
            {
                let already_collected = collected_defs.contains_key(ref_name);
                if !already_collected {
                    if collected_defs.len() >= MAX_RAW_SCHEMA_DEFS {
                        return;
                    }
                    let Some(val_len) = serialized_len(target) else {
                        return;
                    };
                    let key_len = serde_json::to_string(ref_name)
                        .map(|s| s.len())
                        .unwrap_or(ref_name.len() + 2);
                    let entry_cost = key_len.saturating_add(val_len).saturating_add(2);
                    if running_bytes.saturating_add(entry_cost) > MAX_RAW_SCHEMA_JSON_BYTES {
                        return;
                    }
                    *running_bytes = running_bytes.saturating_add(entry_cost);
                    entry_costs.push((ref_name.to_owned(), entry_cost));
                    collected_defs.insert(ref_name.to_owned(), target.clone());
                }

                // Skip re-recursing when we already explored this ref at the same or shallower
                // depth (avoids exponential work on diamond DAGs while keeping branch-scoped
                // cycle tracking intact).
                let next_depth = depth + 1;
                let should_recurse = min_explored_depth
                    .get(ref_name)
                    .is_none_or(|&prev| next_depth < prev);
                if should_recurse {
                    min_explored_depth.insert(ref_name.to_owned(), next_depth);
                    visited_refs.insert(ref_name.to_owned());
                    collect_referenced_defs(
                        target,
                        table,
                        visited_refs,
                        min_explored_depth,
                        collected_defs,
                        entry_costs,
                        running_bytes,
                        next_depth,
                    );
                    visited_refs.remove(ref_name);
                }
            }
            for (k, v) in map {
                if k == "$ref" {
                    continue;
                }
                collect_referenced_defs(
                    v,
                    table,
                    visited_refs,
                    min_explored_depth,
                    collected_defs,
                    entry_costs,
                    running_bytes,
                    depth,
                );
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_referenced_defs(
                    item,
                    table,
                    visited_refs,
                    min_explored_depth,
                    collected_defs,
                    entry_costs,
                    running_bytes,
                    depth,
                );
            }
        }
        _ => {}
    }
}

fn extract_properties(
    schema: &Value,
    table: &serde_json::Map<String, Value>,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Vec<OpenApiFieldDoc> {
    if depth >= MAX_SCHEMA_RECURSION_DEPTH {
        return Vec::new();
    }

    let resolved_owned;
    let effective = if let Some(ref_str) = direct_ref(schema) {
        let Some(ref_name) = ref_target_name(ref_str) else {
            return Vec::new();
        };
        let Some(target) = table.get(ref_name) else {
            return Vec::new();
        };
        if !visited.insert(ref_name.to_owned()) {
            return Vec::new();
        }
        let out = extract_properties(target, table, visited, depth + 1);
        visited.remove(ref_name);
        return out;
    } else if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        let mut merged_props = serde_json::Map::new();
        let mut merged_req = Vec::new();
        for item in all_of {
            let sub = resolve_ref_shallow(item, table).unwrap_or(item);
            if let Some(props) = sub.get("properties").and_then(Value::as_object) {
                for (k, v) in props {
                    merged_props.insert(k.clone(), v.clone());
                }
            }
            if let Some(req) = sub.get("required").and_then(Value::as_array) {
                merged_req.extend(req.iter().cloned());
            }
        }
        resolved_owned = serde_json::json!({
            "properties": merged_props,
            "required": merged_req
        });
        &resolved_owned
    } else {
        schema
    };

    let required_set: HashSet<&str> = effective
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let Some(props) = effective.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };

    let mut fields = Vec::with_capacity(props.len());
    for (prop_name, prop_schema) in props {
        let field = build_field_doc(
            prop_name,
            prop_schema,
            required_set.contains(prop_name.as_str()),
            table,
            visited,
            depth,
        );
        fields.push(field);
    }
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    fields
}

fn build_field_doc(
    name: &str,
    prop: &Value,
    required: bool,
    table: &serde_json::Map<String, Value>,
    visited: &mut HashSet<String>,
    depth: usize,
) -> OpenApiFieldDoc {
    let mut description = prop
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut deprecated = prop
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || description.to_ascii_lowercase().contains("deprecated");

    let mut enum_values = extract_enum_values(prop);

    // Handle `$ref` or single-element `allOf: [{ "$ref": ... }]` (Kubernetes OpenAPI v3 style).
    let target_ref = direct_ref(prop).or_else(|| {
        prop.get("allOf")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().find_map(direct_ref))
    });

    if let Some(ref_str) = target_ref
        && let Some(ref_name) = ref_target_name(ref_str)
        && let Some(target_schema) = table.get(ref_name)
    {
        if description.is_empty() {
            description = target_schema
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
        }
        if enum_values.is_empty() {
            enum_values = extract_enum_values(target_schema);
        }
        if !deprecated {
            deprecated = target_schema
                .get("deprecated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || target_schema
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|d| d.to_ascii_lowercase().contains("deprecated"));
        }

        let short_type = ref_name.rsplit('.').next().unwrap_or(ref_name);
        let children = if visited.insert(ref_name.to_owned()) {
            let c = extract_properties(target_schema, table, visited, depth + 1);
            visited.remove(ref_name);
            c
        } else {
            Vec::new()
        };

        return OpenApiFieldDoc {
            name: name.to_owned(),
            field_type: short_type.to_owned(),
            description,
            required,
            deprecated,
            enum_values,
            children,
        };
    }

    if prop
        .get("x-kubernetes-int-or-string")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return OpenApiFieldDoc {
            name: name.to_owned(),
            field_type: "int-or-string".to_owned(),
            description,
            required,
            deprecated,
            enum_values,
            children: Vec::new(),
        };
    }

    let raw_type = prop.get("type").and_then(Value::as_str).unwrap_or("object");

    if raw_type == "array" {
        if depth >= MAX_SCHEMA_RECURSION_DEPTH {
            return OpenApiFieldDoc {
                name: name.to_owned(),
                field_type: "[]any".to_owned(),
                description,
                required,
                deprecated,
                enum_values,
                children: Vec::new(),
            };
        }
        if let Some(items) = prop.get("items") {
            let item_doc = build_field_doc("items", items, false, table, visited, depth + 1);
            if enum_values.is_empty() {
                enum_values = item_doc.enum_values;
            }
            return OpenApiFieldDoc {
                name: name.to_owned(),
                field_type: format!("[]{}", item_doc.field_type),
                description,
                required,
                deprecated,
                enum_values,
                children: item_doc.children,
            };
        }
        return OpenApiFieldDoc {
            name: name.to_owned(),
            field_type: "[]any".to_owned(),
            description,
            required,
            deprecated,
            enum_values,
            children: Vec::new(),
        };
    }

    let field_type = if raw_type == "object" {
        if let Some(addl) = prop.get("additionalProperties") {
            let val_type = addl.get("type").and_then(Value::as_str).unwrap_or("any");
            format!("map[string]{val_type}")
        } else {
            "object".to_owned()
        }
    } else if let Some(fmt) = prop.get("format").and_then(Value::as_str) {
        format!("{raw_type} ({fmt})")
    } else {
        raw_type.to_owned()
    };

    let children = if raw_type == "object" {
        extract_properties(prop, table, visited, depth + 1)
    } else {
        Vec::new()
    };

    OpenApiFieldDoc {
        name: name.to_owned(),
        field_type,
        description,
        required,
        deprecated,
        enum_values,
        children,
    }
}

fn direct_ref(val: &Value) -> Option<&str> {
    val.get("$ref").and_then(Value::as_str)
}

fn ref_target_name(ref_str: &str) -> Option<&str> {
    ref_str
        .strip_prefix("#/components/schemas/")
        .or_else(|| ref_str.strip_prefix("#/definitions/"))
}

fn resolve_ref_shallow<'a>(
    val: &'a Value,
    table: &'a serde_json::Map<String, Value>,
) -> Option<&'a Value> {
    let ref_str = direct_ref(val)?;
    let name = ref_target_name(ref_str)?;
    table.get(name)
}

fn extract_enum_values(val: &Value) -> Vec<String> {
    val.get("enum")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn http_get_json(client: &Client, uri: &str) -> Result<Value, AppError> {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("accept", "application/json")
        .body(Vec::new())
        .map_err(|err| AppError::internal(format!("failed to build OpenAPI request: {err}")))?;
    let body = client
        .request_text(req)
        .await
        .map_err(|err| map_kube_error(&format!("GET {uri}"), &err))?;
    serde_json::from_str(&body).map_err(AppError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_openapi_v3_and_v2_schemas_with_refs_required_and_enums() {
        let v3 = json!({
            "openapi": "3.0.0",
            "components": {
                "schemas": {
                    "io.k8s.api.core.v1.PodSpec": {
                        "type": "object",
                        "required": ["containers"],
                        "properties": {
                            "restartPolicy": {
                                "type": "string",
                                "description": "Restart policy for all containers.",
                                "enum": ["Always", "OnFailure", "Never"]
                            },
                            "containers": {
                                "type": "array",
                                "items": { "type": "object" },
                                "description": "List of containers."
                            }
                        }
                    },
                    "io.k8s.api.core.v1.Pod": {
                        "type": "object",
                        "description": "Pod is a collection of containers.",
                        "x-kubernetes-group-version-kind": [
                            { "group": "", "version": "v1", "kind": "Pod" }
                        ],
                        "required": ["spec"],
                        "properties": {
                            "spec": {
                                "description": "Specification of the desired behavior of the pod.",
                                "allOf": [{ "$ref": "#/components/schemas/io.k8s.api.core.v1.PodSpec" }]
                            }
                        }
                    }
                }
            }
        });

        let doc = parse_openapi_v3_document(&ClusterId::from("c1"), "v1", "Pod", &v3).unwrap();
        assert_eq!(doc.source_spec, "openapi/v3");
        assert_eq!(doc.kind, "Pod");
        assert_eq!(doc.fields.len(), 1);
        let spec = &doc.fields[0];
        assert_eq!(spec.name, "spec");
        assert!(spec.required);
        assert_eq!(spec.field_type, "PodSpec");
        let restart = spec
            .children
            .iter()
            .find(|f| f.name == "restartPolicy")
            .unwrap();
        assert_eq!(restart.enum_values, vec!["Always", "OnFailure", "Never"]);

        let v2 = json!({
            "swagger": "2.0",
            "definitions": {
                "io.k8s.api.apps.v1.Deployment": {
                    "type": "object",
                    "description": "Deployment enables declarative updates.",
                    "x-kubernetes-group-version-kind": [
                        { "group": "apps", "version": "v1", "kind": "Deployment" }
                    ],
                    "properties": {
                        "replicas": { "type": "integer", "format": "int32" }
                    }
                }
            }
        });
        let doc2 = parse_openapi_v2_document(&ClusterId::from("c1"), "apps/v1", "Deployment", &v2)
            .unwrap();
        assert_eq!(doc2.source_spec, "openapi/v2");
        assert_eq!(doc2.fields[0].field_type, "integer (int32)");
    }

    #[test]
    fn parse_openapi_bounds_deeply_nested_array_items_without_stack_overflow() {
        // DOM-33: deeply nested array `items` must stop at MAX_SCHEMA_RECURSION_DEPTH.
        let mut nested = json!({ "type": "string" });
        for _ in 0..500 {
            nested = json!({ "type": "array", "items": nested });
        }
        let v3 = json!({
            "components": {
                "schemas": {
                    "io.example.v1.Matrix": {
                        "type": "object",
                        "x-kubernetes-group-version-kind": [
                            { "group": "example.io", "version": "v1", "kind": "Matrix" }
                        ],
                        "properties": {
                            "cube": nested
                        }
                    }
                }
            }
        });

        let doc = parse_openapi_v3_document(&ClusterId::from("c1"), "example.io/v1", "Matrix", &v3)
            .unwrap();
        assert_eq!(doc.fields.len(), 1);
        assert!(doc.fields[0].field_type.starts_with("[]"));
        assert!(doc.fields[0].field_type.ends_with("[]any"));
        assert!(doc.fields[0].field_type.len() <= (MAX_SCHEMA_RECURSION_DEPTH + 2) * 2 + 5);
    }

    #[test]
    fn v3_doc_cache_enforces_byte_budget_and_ttl() {
        let now = Instant::now();
        let cap = NonZeroUsize::new(8).unwrap();
        let mut cache = V3DocCache::new(cap, 100);
        let doc_a = Arc::new(json!({ "a": "12345678901234567890" }));
        let doc_b = Arc::new(json!({ "b": "12345678901234567890" }));
        cache.put("api/v1".to_owned(), doc_a, 60, now);
        assert!(cache.get("api/v1", now).is_some());
        cache.put("apis/apps/v1".to_owned(), doc_b, 60, now);
        // Byte budget (100) forces eviction of the older entry (60 + 60 > 100).
        assert!(cache.get("api/v1", now).is_none());
        assert!(cache.get("apis/apps/v1", now).is_some());
        // After TTL expiry, entry is evicted.
        assert!(
            cache
                .get("apis/apps/v1", now + OPENAPI_V3_RAW_DOC_TTL)
                .is_none()
        );
        assert_eq!(cache.total_bytes, 0);
    }
}
