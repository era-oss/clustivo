//! Lazy subscription-driven Kubernetes `watcher` / `reflector` / `Store` manager per
//! `(cluster, GVK, namespace)` with exponential backoff, chunked initial load, delta updates,
//! cancellation, and 16-concurrency namespace-scoped fallback on `403`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clustivo_types::{
    AppError, ClusterId, ErrorKind, ResourceKindRef, ResourceRecord, ResourceUid,
};
use dashmap::DashMap;
use futures_util::StreamExt;
use kube::Client;
use kube::api::{Api, DynamicObject, ListParams};
use kube::discovery::ApiResource;
#[cfg(any(test, feature = "test-support"))]
use kube::runtime::reflector::{self, Store};
use kube::runtime::watcher::{self, Event as WatcherEvent};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::discovery::{DiscoveryCache, PrinterColumnSpec};
use crate::error::{
    is_sign_in_error, is_timeout_error, is_transient_transport_error, map_kube_error,
};
use crate::projection::project_dynamic_object;

/// Maximum rows emitted per initial-load chunk so UI tables remain responsive at 100k+ rows.
pub const INITIAL_CHUNK_SIZE: usize = 2_000;
/// Maximum concurrent namespace-scoped `list` requests when cluster-wide list returns `403`.
pub const MAX_CONCURRENT_NAMESPACE_LISTS: usize = 16;
/// Page size used when paginating [`WatchManager::list_namespaces_fallback`] list calls.
pub const NAMESPACE_FALLBACK_PAGE_LIMIT: u32 = 500;
/// Safety ceiling preventing infinite loops if an apiserver repeatedly emits a continue token.
const MAX_NAMESPACE_FALLBACK_PAGES: usize = 1_000;
/// Upper bound on buffered multi-namespace delta batches prior to initial snapshot flush.
const MAX_DEFERRED_DELTAS: usize = 4_096;
/// Upper bound on total buffered delta items (upserts + deletes) prior to initial snapshot flush.
const MAX_DEFERRED_DELTA_ITEMS: usize = 16_384;

/// Returns Clustivo's default [`watcher::Config`] configured with `any_semantic()`
/// (`resourceVersion=0`, `resourceVersionMatch=NotOlderThan`) and `page_size = None` so initial
/// list requests actually send `resourceVersion=0` on the wire and can be served from the
/// apiserver watch cache instead of forcing quorum etcd reads.
///
/// In `kube` 5.3.0, `watcher::Config::default()` sets `page_size = Some(500)`, and
/// `kube-core`'s `ListParams::populate_qp` suppresses `resourceVersion=0` whenever `limit` is set,
/// so clearing `page_size` is required for `any_semantic()` to take effect on `ListWatch` calls.
///
/// Note: `kube` 5.3.0 also exposes `.streaming_lists()` (`WatchList` / `sendInitialEvents=true`),
/// which is intentionally not enabled unconditionally because Kubernetes < 1.33 clusters without
/// `WatchList` enabled reject `sendInitialEvents=true`.
#[must_use]
pub fn default_watcher_config() -> watcher::Config {
    let mut cfg = watcher::Config::default().any_semantic();
    cfg.page_size = None;
    cfg
}

/// Delta or reset batch emitted by a [`WatchManager`] subscription.
#[derive(Clone, Debug)]
pub struct WatchBatch {
    pub cluster_id: ClusterId,
    pub kind: ResourceKindRef,
    pub is_reset: bool,
    pub upserts: Vec<ResourceRecord>,
    pub deletes: Vec<ResourceUid>,
}

/// Normalized namespace scope for a [`WatchManager`] subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchNamespaceScope {
    All,
    Single(String),
    Multiple(Vec<String>),
}

/// Normalizes `(namespace, namespaces)` into a deduplicated, sorted [`WatchNamespaceScope`].
#[must_use]
pub fn normalize_watch_namespaces(
    namespace: Option<String>,
    namespaces: Vec<String>,
) -> WatchNamespaceScope {
    let mut set = std::collections::BTreeSet::new();
    if let Some(ns) = namespace {
        let trimmed = ns.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_owned());
        }
    }
    for ns in namespaces {
        let trimmed = ns.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_owned());
        }
    }
    let list: Vec<String> = set.into_iter().collect();
    match list.len() {
        0 => WatchNamespaceScope::All,
        1 => WatchNamespaceScope::Single(list[0].clone()),
        _ => WatchNamespaceScope::Multiple(list),
    }
}

fn watch_key_namespace(scope: &WatchNamespaceScope) -> Option<String> {
    match scope {
        WatchNamespaceScope::All => None,
        WatchNamespaceScope::Single(ns) => Some(ns.clone()),
        WatchNamespaceScope::Multiple(list) => Some(format!("ns:{}", list.join(","))),
    }
}

/// Unique key for a watched resource subscription.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WatchKey {
    pub kind_canonical: String,
    pub namespace: Option<String>,
}

struct ActiveWatch {
    watch_gen: u64,
    cancel: CancellationToken,
    #[cfg(any(test, feature = "test-support"))]
    store: Store<DynamicObject>,
    #[cfg(any(test, feature = "test-support"))]
    kind: ResourceKindRef,
    #[cfg(any(test, feature = "test-support"))]
    printer_columns: Vec<PrinterColumnSpec>,
}

/// Removes an exited reflector entry from `watches` (only if its generation still matches) and
/// cancels any linked exit token so cancellation bridges always exit deterministically.
struct WatchCleanupGuard {
    watches: Arc<DashMap<WatchKey, ActiveWatch>>,
    key: WatchKey,
    watch_gen: u64,
    on_exit_cancel: Option<CancellationToken>,
}

impl Drop for WatchCleanupGuard {
    fn drop(&mut self) {
        self.watches
            .remove_if(&self.key, |_, active| active.watch_gen == self.watch_gen);
        if let Some(tok) = self.on_exit_cancel.take() {
            tok.cancel();
        }
    }
}

/// Manages lazy `watcher` + `reflector` + `Store<DynamicObject>` streams for a single cluster.
pub struct WatchManager {
    cluster_id: ClusterId,
    watches: Arc<DashMap<WatchKey, ActiveWatch>>,
    next_gen: AtomicU64,
    fallback_namespaces: Arc<RwLock<Vec<String>>>,
}

impl Drop for WatchManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

impl std::fmt::Debug for WatchManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchManager")
            .field("cluster_id", &self.cluster_id)
            .field("active_watch_count", &self.watches.len())
            .finish()
    }
}

impl WatchManager {
    #[must_use]
    pub fn new(cluster_id: ClusterId) -> Self {
        Self {
            cluster_id,
            watches: Arc::new(DashMap::new()),
            next_gen: AtomicU64::new(1),
            fallback_namespaces: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Configures fallback namespaces used when an all-namespaces watch for a namespaced
    /// resource receives `403 Forbidden`.
    pub fn set_fallback_namespaces(&self, namespaces: Vec<String>) {
        if let Ok(mut guard) = self.fallback_namespaces.write() {
            *guard = namespaces;
        }
    }

    /// Returns currently configured fallback namespaces.
    #[must_use]
    pub fn fallback_namespaces(&self) -> Vec<String> {
        self.fallback_namespaces
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns the number of currently registered reflector watches.
    #[must_use]
    pub fn active_watch_count(&self) -> usize {
        self.watches.len()
    }

    /// Starts (or replaces) a reflector-backed watch for `(kind, namespace)`.
    /// Emits chunked initial snapshots and incremental deltas onto `tx` until cancelled,
    /// unwatched, or halted by an auth/sign-in failure.
    pub fn start_watch(
        &self,
        client: Client,
        discovery: &DiscoveryCache,
        kind: ResourceKindRef,
        namespace: Option<String>,
        tx: mpsc::Sender<Result<WatchBatch, AppError>>,
        parent_cancel: CancellationToken,
    ) -> WatchKey {
        self.start_watch_with_exit_token(
            client,
            discovery,
            kind,
            namespace,
            tx,
            parent_cancel,
            None,
        )
    }

    /// Crate-internal variant that also cancels `on_exit_cancel` when the reflector exits,
    /// allowing `ClusterPool` cancellation bridges to terminate cleanly without leaking.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_watch_with_exit_token(
        &self,
        client: Client,
        discovery: &DiscoveryCache,
        kind: ResourceKindRef,
        namespace: Option<String>,
        tx: mpsc::Sender<Result<WatchBatch, AppError>>,
        parent_cancel: CancellationToken,
        on_exit_cancel: Option<CancellationToken>,
    ) -> WatchKey {
        self.start_watch_namespaces_with_exit_token(
            client,
            discovery,
            kind,
            namespace,
            Vec::new(),
            tx,
            parent_cancel,
            on_exit_cancel,
        )
    }

    /// Starts (or replaces) a reflector-backed watch scoped to one or more explicit namespaces
    /// (zero cluster-wide `Api::all` requests when `kind.namespaced` and namespaces are given).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_watch_namespaces_with_exit_token(
        &self,
        client: Client,
        discovery: &DiscoveryCache,
        kind: ResourceKindRef,
        namespace: Option<String>,
        namespaces: Vec<String>,
        tx: mpsc::Sender<Result<WatchBatch, AppError>>,
        parent_cancel: CancellationToken,
        on_exit_cancel: Option<CancellationToken>,
    ) -> WatchKey {
        let scope = if kind.namespaced {
            normalize_watch_namespaces(namespace, namespaces)
        } else {
            WatchNamespaceScope::All
        };
        let key = WatchKey {
            kind_canonical: kind.canonical_key(),
            namespace: watch_key_namespace(&scope),
        };
        let watch_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);

        let (ar, printer_columns) = discovery.api_resource_for(&kind);
        #[cfg(any(test, feature = "test-support"))]
        let writer = reflector::store::Writer::<DynamicObject>::new(ar.clone());
        #[cfg(any(test, feature = "test-support"))]
        let store = writer.as_reader();
        let cancel = parent_cancel.child_token();

        // Atomically insert and cancel any previously registered watch for the exact same key.
        if let Some(prev) = self.watches.insert(
            key.clone(),
            ActiveWatch {
                watch_gen,
                cancel: cancel.clone(),
                #[cfg(any(test, feature = "test-support"))]
                store,
                #[cfg(any(test, feature = "test-support"))]
                kind: kind.clone(),
                #[cfg(any(test, feature = "test-support"))]
                printer_columns: printer_columns.clone(),
            },
        ) {
            prev.cancel.cancel();
        }

        // Cancel stale watches for OTHER namespaces of the same kind (and if a newer generation
        // for the same kind already superseded us concurrently, immediately self-evict).
        let mut superseded = false;
        let mut stale_keys = Vec::new();
        for entry in self.watches.iter() {
            if entry.key().kind_canonical == key.kind_canonical && entry.key() != &key {
                if entry.value().watch_gen < watch_gen {
                    stale_keys.push(entry.key().clone());
                } else {
                    superseded = true;
                }
            }
        }
        for stale_key in stale_keys {
            if let Some((_, stale)) = self
                .watches
                .remove_if(&stale_key, |_, active| active.watch_gen < watch_gen)
            {
                stale.cancel.cancel();
            }
        }
        if superseded {
            self.watches
                .remove_if(&key, |_, active| active.watch_gen == watch_gen);
            cancel.cancel();
            if let Some(tok) = on_exit_cancel {
                tok.cancel();
            }
            return key;
        }

        let cluster_id = self.cluster_id.clone();
        let fallback_namespaces = Arc::clone(&self.fallback_namespaces);
        let cleanup = WatchCleanupGuard {
            watches: Arc::clone(&self.watches),
            key: key.clone(),
            watch_gen,
            on_exit_cancel,
        };
        tokio::spawn(async move {
            let _cleanup = cleanup;
            match scope {
                WatchNamespaceScope::All => {
                    run_reflector_loop(
                        cluster_id,
                        client,
                        ar,
                        kind,
                        None,
                        printer_columns,
                        #[cfg(any(test, feature = "test-support"))]
                        writer,
                        tx,
                        cancel,
                        fallback_namespaces,
                    )
                    .await;
                }
                WatchNamespaceScope::Single(ns) => {
                    run_reflector_loop(
                        cluster_id,
                        client,
                        ar,
                        kind,
                        Some(ns),
                        printer_columns,
                        #[cfg(any(test, feature = "test-support"))]
                        writer,
                        tx,
                        cancel,
                        fallback_namespaces,
                    )
                    .await;
                }
                WatchNamespaceScope::Multiple(ns_list)
                    if ns_list.len() > MAX_CONCURRENT_NAMESPACE_LISTS =>
                {
                    run_namespaced_fallback_loop(
                        cluster_id,
                        client,
                        ar,
                        kind,
                        printer_columns,
                        ns_list,
                        tx,
                        cancel,
                    )
                    .await;
                }
                WatchNamespaceScope::Multiple(ns_list) => {
                    run_multi_namespace_watch_loop(
                        cluster_id,
                        client,
                        ar,
                        kind,
                        printer_columns,
                        ns_list,
                        tx,
                        cancel,
                    )
                    .await;
                }
            }
        });

        key
    }

    /// Convenience helper returning a [`ReceiverStream`] of [`WatchBatch`] deltas for `(kind, namespace)`.
    pub fn watch_stream(
        &self,
        client: Client,
        discovery: &DiscoveryCache,
        kind: ResourceKindRef,
        namespace: Option<String>,
        parent_cancel: CancellationToken,
    ) -> (WatchKey, ReceiverStream<Result<WatchBatch, AppError>>) {
        let (tx, rx) = mpsc::channel(64);
        let key = self.start_watch(client, discovery, kind, namespace, tx, parent_cancel);
        (key, ReceiverStream::new(rx))
    }

    /// Cancels and removes any active watch matching `kind` (across all namespaces if `namespace`
    /// is `None`, or for that specific namespace).
    pub fn stop_watch(&self, kind: &ResourceKindRef, namespace: Option<&str>) {
        let canonical = kind.canonical_key();
        let keys_to_remove: Vec<WatchKey> = self
            .watches
            .iter()
            .filter(|entry| {
                entry.key().kind_canonical == canonical
                    && namespace.is_none_or(|ns| entry.key().namespace.as_deref() == Some(ns))
            })
            .map(|entry| entry.key().clone())
            .collect();

        for key in keys_to_remove {
            if let Some((_, active)) = self.watches.remove(&key) {
                active.cancel.cancel();
            }
        }
    }

    /// Cancels and clears all active watches for this cluster.
    pub fn stop_all(&self) {
        let keys: Vec<WatchKey> = self.watches.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            if let Some((_, active)) = self.watches.remove(&key) {
                active.cancel.cancel();
            }
        }
    }

    /// Returns a point-in-time snapshot of all cached [`ResourceRecord`]s currently held in the
    /// reflector `Store` for `(kind, namespace)`.
    ///
    /// Note: production builds stream deltas directly without retaining a duplicate full
    /// `DynamicObject` store in RAM (returns empty unless compiled with `test-support`/`cfg(test)`).
    #[must_use]
    pub fn cached_records(
        &self,
        #[cfg_attr(not(any(test, feature = "test-support")), allow(unused_variables))]
        kind: &ResourceKindRef,
        #[cfg_attr(not(any(test, feature = "test-support")), allow(unused_variables))]
        namespace: Option<&str>,
    ) -> Vec<ResourceRecord> {
        #[cfg(any(test, feature = "test-support"))]
        {
            let key = WatchKey {
                kind_canonical: kind.canonical_key(),
                namespace: namespace.map(str::to_owned),
            };
            let Some(entry) = self.watches.get(&key) else {
                return Vec::new();
            };
            entry
                .store
                .state()
                .into_iter()
                .map(|obj| {
                    project_dynamic_object(
                        &self.cluster_id,
                        &entry.kind,
                        &obj,
                        &entry.printer_columns,
                    )
                })
                .collect()
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            Vec::new()
        }
    }

    /// Lists resources across a list of explicit namespaces capped at
    /// [`MAX_CONCURRENT_NAMESPACE_LISTS`] (16) concurrent requests—used as a safe fallback when
    /// cluster-wide listing returns `403 Forbidden`. Uses [`JoinSet`] so remaining tasks are
    /// aborted automatically on early error or caller drop.
    pub async fn list_namespaces_fallback(
        &self,
        client: &Client,
        discovery: &DiscoveryCache,
        kind: &ResourceKindRef,
        namespaces: &[String],
    ) -> Result<Vec<ResourceRecord>, AppError> {
        let (ar, printer_columns) = discovery.api_resource_for(kind);
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_NAMESPACE_LISTS));
        let mut join_set = JoinSet::new();

        for ns in namespaces {
            let permit_sem = Arc::clone(&semaphore);
            let client = client.clone();
            let ar = ar.clone();
            let ns = ns.clone();
            let cluster_id = self.cluster_id.clone();
            let kind_cloned = kind.clone();
            let cols = printer_columns.clone();

            join_set.spawn(async move {
                let _permit = permit_sem
                    .acquire_owned()
                    .await
                    .map_err(|_| AppError::cancelled())?;
                list_namespace_paginated(client, ar, ns, cluster_id, kind_cloned, cols, false).await
            });
        }

        let mut all = Vec::new();
        while let Some(res) = join_set.join_next().await {
            let chunk = res.map_err(|err| {
                AppError::internal(format!("namespace list task failed: {err}"))
            })??;
            all.extend(chunk);
        }
        Ok(all)
    }
}

async fn list_namespace_paginated(
    client: Client,
    ar: ApiResource,
    ns: String,
    cluster_id: ClusterId,
    kind: ResourceKindRef,
    cols: Vec<PrinterColumnSpec>,
    strip_managed_fields: bool,
) -> Result<Vec<ResourceRecord>, AppError> {
    let api: Api<DynamicObject> = Api::namespaced_with(client, &ns, &ar);
    let mut items = Vec::new();
    let mut continue_token: Option<String> = None;
    let mut seen_tokens = std::collections::HashSet::<String>::new();
    let mut pages = 0usize;
    loop {
        let mut lp = ListParams::default().limit(NAMESPACE_FALLBACK_PAGE_LIMIT);
        if let Some(ref tok) = continue_token {
            lp = lp.continue_token(tok);
        }
        match api.list(&lp).await {
            Ok(list) => {
                items.extend(list.items.iter().map(|obj| {
                    let mut rec = project_dynamic_object(&cluster_id, &kind, obj, &cols);
                    if strip_managed_fields {
                        strip_summary_managed_fields(&mut rec);
                    }
                    rec
                }));
                match list.metadata.continue_.filter(|t| !t.is_empty()) {
                    Some(next) if pages + 1 < MAX_NAMESPACE_FALLBACK_PAGES => {
                        if !seen_tokens.insert(next.clone()) {
                            return Err(AppError::internal(format!(
                                "list {ns}/{}: repeated pagination continue token",
                                ar.plural
                            )));
                        }
                        continue_token = Some(next);
                        pages += 1;
                    }
                    Some(_) => {
                        return Err(AppError::internal(format!(
                            "list {ns}/{}: exceeded maximum pagination limit ({MAX_NAMESPACE_FALLBACK_PAGES} pages)",
                            ar.plural
                        )));
                    }
                    None => return Ok(items),
                }
            }
            Err(kube::Error::Api(status)) if status.code == 403 => {
                // Skip individually forbidden namespaces gracefully.
                return Ok(Vec::new());
            }
            Err(err) => {
                return Err(map_kube_error(&format!("list {ns}/{}", ar.plural), &err));
            }
        }
    }
}

async fn send_watch_item(
    tx: &mpsc::Sender<Result<WatchBatch, AppError>>,
    item: Result<WatchBatch, AppError>,
    cancel: &CancellationToken,
) -> bool {
    if cancel.is_cancelled() {
        return false;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        res = tx.send(item) => res.is_ok(),
    }
}

/// Maximum consecutive transient watch transport errors (e.g. idle HTTP/2 `SendRequest` drops,
/// connection resets, EOF) retried silently with backoff before forwarding `Err` to callers.
const TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD: u32 = 3;

fn is_watch_gone_410(err: &watcher::Error) -> bool {
    match err {
        watcher::Error::WatchError(status) => status.code == 410,
        watcher::Error::InitialListFailed(kube::Error::Api(status))
        | watcher::Error::WatchStartFailed(kube::Error::Api(status))
        | watcher::Error::WatchFailed(kube::Error::Api(status)) => status.code == 410,
        _ => false,
    }
}

fn strip_summary_managed_fields(rec: &mut ResourceRecord) {
    let Some(summary) = rec.summary_json.as_mut() else {
        return;
    };
    let needs_strip = summary.as_object().is_some_and(|root| {
        root.contains_key("managedFields")
            || root
                .get("metadata")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|meta| meta.contains_key("managedFields"))
    });
    if !needs_strip {
        return;
    }
    if let Some(root) = std::sync::Arc::make_mut(summary).as_object_mut() {
        root.remove("managedFields");
        if let Some(meta) = root
            .get_mut("metadata")
            .and_then(serde_json::Value::as_object_mut)
        {
            meta.remove("managedFields");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_reflector_loop(
    cluster_id: ClusterId,
    client: Client,
    ar: ApiResource,
    kind: ResourceKindRef,
    namespace: Option<String>,
    printer_columns: Vec<PrinterColumnSpec>,
    #[cfg(any(test, feature = "test-support"))] writer: reflector::store::Writer<DynamicObject>,
    tx: mpsc::Sender<Result<WatchBatch, AppError>>,
    cancel: CancellationToken,
    fallback_namespaces: Arc<RwLock<Vec<String>>>,
) {
    let is_all_namespaces = namespace.as_deref().is_none_or(str::is_empty);
    let api: Api<DynamicObject> = match (&namespace, kind.namespaced) {
        (Some(ns), true) if !ns.is_empty() => Api::namespaced_with(client.clone(), ns, &ar),
        _ => Api::all_with(client.clone(), &ar),
    };

    let raw_stream = watcher::watcher(api, default_watcher_config());
    #[cfg(any(test, feature = "test-support"))]
    let mut reflected = std::pin::pin!(reflector::reflector(writer, raw_stream));
    #[cfg(not(any(test, feature = "test-support")))]
    let mut reflected = std::pin::pin!(raw_stream);

    let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
    let mut init_buffer: Vec<ResourceRecord> = Vec::new();
    let mut has_completed_initial_load = false;
    let mut sent_first_init_chunk = false;
    let mut backoff_ms: u64 = 500;
    let mut consecutive_transient_errors: u32 = 0;
    let mut fallback_target_namespaces: Option<Vec<String>> = None;

    loop {
        let next_event = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            ev = reflected.next() => ev,
        };

        let Some(event_result) = next_event else {
            break;
        };

        match event_result {
            Ok(WatcherEvent::Init) => {
                init_buffer.clear();
                if !has_completed_initial_load {
                    known_rvs.clear();
                    sent_first_init_chunk = false;
                }
                backoff_ms = 500;
            }
            Ok(WatcherEvent::InitApply(obj)) => {
                let mut rec = project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                strip_summary_managed_fields(&mut rec);
                if !has_completed_initial_load {
                    known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                    init_buffer.push(rec);
                    if init_buffer.len() >= INITIAL_CHUNK_SIZE {
                        let chunk = std::mem::take(&mut init_buffer);
                        let is_reset = !sent_first_init_chunk;
                        sent_first_init_chunk = true;
                        if !send_watch_item(
                            &tx,
                            Ok(WatchBatch {
                                cluster_id: cluster_id.clone(),
                                kind: kind.clone(),
                                is_reset,
                                upserts: chunk,
                                deletes: Vec::new(),
                            }),
                            &cancel,
                        )
                        .await
                        {
                            return;
                        }
                    }
                } else {
                    init_buffer.push(rec);
                }
            }
            Ok(WatcherEvent::InitDone) => {
                backoff_ms = 500;
                consecutive_transient_errors = 0;
                if !has_completed_initial_load {
                    has_completed_initial_load = true;
                    if !init_buffer.is_empty() || !sent_first_init_chunk {
                        let chunk = std::mem::take(&mut init_buffer);
                        let is_reset = !sent_first_init_chunk;
                        if !send_watch_item(
                            &tx,
                            Ok(WatchBatch {
                                cluster_id: cluster_id.clone(),
                                kind: kind.clone(),
                                is_reset,
                                upserts: chunk,
                                deletes: Vec::new(),
                            }),
                            &cancel,
                        )
                        .await
                        {
                            break;
                        }
                    }
                } else {
                    // Reconnect delta diff against previous store state, chunked at INITIAL_CHUNK_SIZE.
                    let mut next_rvs = HashMap::with_capacity(init_buffer.len());
                    let mut upserts = Vec::new();
                    for rec in init_buffer.drain(..) {
                        next_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                        let unchanged = known_rvs
                            .get(&rec.key.uid)
                            .is_some_and(|rv| !rv.is_empty() && rv == &rec.resource_version);
                        if !unchanged {
                            upserts.push(rec);
                        }
                    }
                    let deletes: Vec<ResourceUid> = known_rvs
                        .keys()
                        .filter(|uid| !next_rvs.contains_key(*uid))
                        .cloned()
                        .collect();
                    known_rvs = next_rvs;

                    if upserts.is_empty() {
                        if !deletes.is_empty()
                            && !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset: false,
                                    upserts: Vec::new(),
                                    deletes,
                                }),
                                &cancel,
                            )
                            .await
                        {
                            break;
                        }
                    } else {
                        let mut pending_deletes = deletes;
                        while !upserts.is_empty() {
                            let take = upserts.len().min(INITIAL_CHUNK_SIZE);
                            let chunk: Vec<ResourceRecord> = upserts.drain(..take).collect();
                            let batch_deletes = std::mem::take(&mut pending_deletes);
                            if !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset: false,
                                    upserts: chunk,
                                    deletes: batch_deletes,
                                }),
                                &cancel,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    }
                }
                init_buffer.clear();
                init_buffer.shrink_to(0);
            }
            Ok(WatcherEvent::Apply(obj)) => {
                backoff_ms = 500;
                consecutive_transient_errors = 0;
                let mut rec = project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                strip_summary_managed_fields(&mut rec);
                known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                if !send_watch_item(
                    &tx,
                    Ok(WatchBatch {
                        cluster_id: cluster_id.clone(),
                        kind: kind.clone(),
                        is_reset: false,
                        upserts: vec![rec],
                        deletes: Vec::new(),
                    }),
                    &cancel,
                )
                .await
                {
                    break;
                }
            }
            Ok(WatcherEvent::Delete(obj)) => {
                backoff_ms = 500;
                consecutive_transient_errors = 0;
                let rec = project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                let uid = rec.key.uid;
                known_rvs.remove(&uid);
                if !send_watch_item(
                    &tx,
                    Ok(WatchBatch {
                        cluster_id: cluster_id.clone(),
                        kind: kind.clone(),
                        is_reset: false,
                        upserts: Vec::new(),
                        deletes: vec![uid],
                    }),
                    &cancel,
                )
                .await
                {
                    break;
                }
            }
            Err(watch_err) => {
                if is_watch_gone_410(&watch_err) {
                    tracing::debug!(
                        cluster = %cluster_id,
                        resource = %ar.plural,
                        error = %watch_err,
                        "watch received 410 Gone (etcd compaction); relisting silently"
                    );
                    backoff_ms = 500;
                    continue;
                }
                let app_err = classify_watcher_error(&ar.plural, &watch_err);
                if app_err.kind == ErrorKind::Forbidden && is_all_namespaces && kind.namespaced {
                    let mut ns_list = fallback_namespaces
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let default_ns = client.default_namespace().trim();
                    if ns_list.is_empty() && !default_ns.is_empty() {
                        ns_list.push(default_ns.to_owned());
                    }
                    ns_list.retain(|n| !n.trim().is_empty());
                    ns_list.sort();
                    ns_list.dedup();
                    if !ns_list.is_empty() {
                        tracing::info!(
                            cluster = %cluster_id,
                            resource = %ar.plural,
                            namespaces = ?ns_list,
                            "cluster-wide watch returned 403 Forbidden; falling back to namespace-scoped watch/list"
                        );
                        fallback_target_namespaces = Some(ns_list);
                        break;
                    }
                }
                let halt = is_sign_in_error(&app_err) || app_err.kind == ErrorKind::Forbidden;
                let suppress_transient = is_transient_transport_error(&app_err)
                    && !(is_timeout_error(&app_err) && !has_completed_initial_load);
                if suppress_transient {
                    consecutive_transient_errors = consecutive_transient_errors.saturating_add(1);
                    if consecutive_transient_errors < TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD {
                        tracing::debug!(
                            cluster = %cluster_id,
                            resource = %ar.plural,
                            attempt = consecutive_transient_errors,
                            threshold = TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD,
                            error = %app_err.message,
                            "watch transport error; retrying silently with backoff"
                        );
                    } else if !send_watch_item(&tx, Err(app_err), &cancel).await {
                        break;
                    }
                } else {
                    consecutive_transient_errors = 0;
                    if !send_watch_item(&tx, Err(app_err), &cancel).await || halt {
                        break;
                    }
                }
                // Bounded exponential backoff (500ms -> 1s -> 2s -> ... -> 30s) honoring cancellation.
                let delay = Duration::from_millis(backoff_ms);
                backoff_ms = (backoff_ms.saturating_mul(2)).min(30_000);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(delay) => {}
                }
            }
        }
    }

    if let Some(ns_list) = fallback_target_namespaces {
        run_namespaced_fallback_loop(
            cluster_id,
            client,
            ar,
            kind,
            printer_columns,
            ns_list,
            tx,
            cancel,
        )
        .await;
    }
}

async fn flush_multi_ns_initial(
    cluster_id: &ClusterId,
    kind: &ResourceKindRef,
    initial_records: &mut Vec<ResourceRecord>,
    deferred_deltas: &mut Vec<WatchBatch>,
    tx: &mpsc::Sender<Result<WatchBatch, AppError>>,
    cancel: &CancellationToken,
) -> bool {
    if initial_records.is_empty() {
        if !send_watch_item(
            tx,
            Ok(WatchBatch {
                cluster_id: cluster_id.clone(),
                kind: kind.clone(),
                is_reset: true,
                upserts: Vec::new(),
                deletes: Vec::new(),
            }),
            cancel,
        )
        .await
        {
            return false;
        }
    } else {
        let mut idx = 0usize;
        while !initial_records.is_empty() {
            let take = initial_records.len().min(INITIAL_CHUNK_SIZE);
            let chunk: Vec<ResourceRecord> = initial_records.drain(..take).collect();
            if !send_watch_item(
                tx,
                Ok(WatchBatch {
                    cluster_id: cluster_id.clone(),
                    kind: kind.clone(),
                    is_reset: idx == 0,
                    upserts: chunk,
                    deletes: Vec::new(),
                }),
                cancel,
            )
            .await
            {
                return false;
            }
            idx += 1;
        }
    }
    for delta in deferred_deltas.drain(..) {
        if !send_watch_item(tx, Ok(delta), cancel).await {
            return false;
        }
    }
    initial_records.shrink_to(0);
    deferred_deltas.shrink_to(0);
    true
}

#[allow(clippy::too_many_arguments)]
async fn run_multi_namespace_watch_loop(
    cluster_id: ClusterId,
    client: Client,
    ar: ApiResource,
    kind: ResourceKindRef,
    printer_columns: Vec<PrinterColumnSpec>,
    namespaces: Vec<String>,
    tx: mpsc::Sender<Result<WatchBatch, AppError>>,
    cancel: CancellationToken,
) {
    enum SubMsg {
        InitBatch {
            ns: String,
            records: Vec<ResourceRecord>,
        },
        InitSettled {
            ns: String,
        },
        Delta(WatchBatch),
        Err(AppError),
    }

    let (sub_tx, mut sub_rx) = mpsc::channel::<SubMsg>(64);
    let mut pending_init: std::collections::HashSet<String> = namespaces.iter().cloned().collect();
    let mut join_set = JoinSet::new();

    for ns in namespaces {
        let client = client.clone();
        let ar = ar.clone();
        let kind = kind.clone();
        let cols = printer_columns.clone();
        let cid = cluster_id.clone();
        let sub_tx = sub_tx.clone();
        let cancel = cancel.clone();

        join_set.spawn(async move {
            let api: Api<DynamicObject> = Api::namespaced_with(client, &ns, &ar);
            let mut stream = std::pin::pin!(watcher::watcher(api, default_watcher_config()));
            let mut init_buffer: Vec<ResourceRecord> = Vec::new();
            let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
            let mut has_completed_initial_load = false;
            let mut sent_init_settled = false;
            let mut backoff_ms: u64 = 500;
            let mut consecutive_transient_errors: u32 = 0;

            loop {
                let next_event = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    ev = stream.next() => ev,
                };
                let Some(event_result) = next_event else {
                    break;
                };
                match event_result {
                    Ok(WatcherEvent::Init) => {
                        init_buffer.clear();
                        backoff_ms = 500;
                    }
                    Ok(WatcherEvent::InitApply(obj)) => {
                        let mut rec = project_dynamic_object(&cid, &kind, &obj, &cols);
                        strip_summary_managed_fields(&mut rec);
                        init_buffer.push(rec);
                    }
                    Ok(WatcherEvent::InitDone) => {
                        backoff_ms = 500;
                        consecutive_transient_errors = 0;
                        if !has_completed_initial_load {
                            has_completed_initial_load = true;
                            sent_init_settled = true;
                            known_rvs.clear();
                            for rec in &init_buffer {
                                known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                            }
                            let records = std::mem::take(&mut init_buffer);
                            if sub_tx
                                .send(SubMsg::InitBatch {
                                    ns: ns.clone(),
                                    records,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else {
                            let mut next_rvs = HashMap::with_capacity(init_buffer.len());
                            let mut upserts = Vec::new();
                            for rec in init_buffer.drain(..) {
                                next_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                                let unchanged = known_rvs.get(&rec.key.uid).is_some_and(|rv| {
                                    !rv.is_empty() && rv == &rec.resource_version
                                });
                                if !unchanged {
                                    upserts.push(rec);
                                }
                            }
                            init_buffer.shrink_to(0);
                            let deletes: Vec<ResourceUid> = known_rvs
                                .keys()
                                .filter(|uid| !next_rvs.contains_key(*uid))
                                .cloned()
                                .collect();
                            known_rvs = next_rvs;
                            if (!upserts.is_empty() || !deletes.is_empty())
                                && sub_tx
                                    .send(SubMsg::Delta(WatchBatch {
                                        cluster_id: cid.clone(),
                                        kind: kind.clone(),
                                        is_reset: false,
                                        upserts,
                                        deletes,
                                    }))
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                        }
                    }
                    Ok(WatcherEvent::Apply(obj)) => {
                        backoff_ms = 500;
                        consecutive_transient_errors = 0;
                        let mut rec = project_dynamic_object(&cid, &kind, &obj, &cols);
                        strip_summary_managed_fields(&mut rec);
                        known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                        if sub_tx
                            .send(SubMsg::Delta(WatchBatch {
                                cluster_id: cid.clone(),
                                kind: kind.clone(),
                                is_reset: false,
                                upserts: vec![rec],
                                deletes: Vec::new(),
                            }))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WatcherEvent::Delete(obj)) => {
                        backoff_ms = 500;
                        consecutive_transient_errors = 0;
                        let rec = project_dynamic_object(&cid, &kind, &obj, &cols);
                        let uid = rec.key.uid;
                        known_rvs.remove(&uid);
                        if sub_tx
                            .send(SubMsg::Delta(WatchBatch {
                                cluster_id: cid.clone(),
                                kind: kind.clone(),
                                is_reset: false,
                                upserts: Vec::new(),
                                deletes: vec![uid],
                            }))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(watch_err) => {
                        if is_watch_gone_410(&watch_err) {
                            backoff_ms = 500;
                            continue;
                        }
                        let app_err = classify_watcher_error(&ar.plural, &watch_err);
                        if app_err.kind == ErrorKind::Forbidden {
                            tracing::debug!(
                                cluster = %cid,
                                namespace = %ns,
                                resource = %ar.plural,
                                "skipping forbidden namespace in multi-namespace watch"
                            );
                            if !sent_init_settled {
                                sent_init_settled = true;
                                drop(sub_tx.send(SubMsg::InitSettled { ns: ns.clone() }).await);
                            }
                            break;
                        }
                        let halt = is_sign_in_error(&app_err);
                        let suppress_transient = is_transient_transport_error(&app_err)
                            && !(is_timeout_error(&app_err) && !has_completed_initial_load);
                        if !sent_init_settled {
                            sent_init_settled = true;
                            drop(sub_tx.send(SubMsg::InitSettled { ns: ns.clone() }).await);
                        }
                        if suppress_transient {
                            consecutive_transient_errors =
                                consecutive_transient_errors.saturating_add(1);
                            if consecutive_transient_errors
                                >= TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD
                                && sub_tx.send(SubMsg::Err(app_err)).await.is_err()
                            {
                                break;
                            }
                        } else {
                            consecutive_transient_errors = 0;
                            if sub_tx.send(SubMsg::Err(app_err)).await.is_err() || halt {
                                break;
                            }
                        }
                        let delay = Duration::from_millis(backoff_ms);
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(30_000);
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            () = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
            if !sent_init_settled {
                drop(sub_tx.send(SubMsg::InitSettled { ns }).await);
            }
        });
    }
    drop(sub_tx);

    let mut initial_records: Vec<ResourceRecord> = Vec::new();
    let mut deferred_deltas: Vec<WatchBatch> = Vec::new();
    let mut deferred_delta_items: usize = 0;
    let mut flushed_initial = false;

    loop {
        let next_msg = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            msg = sub_rx.recv() => msg,
        };
        let Some(msg) = next_msg else {
            break;
        };
        match msg {
            SubMsg::InitBatch { ns, records } => {
                if !flushed_initial {
                    initial_records.extend(records);
                    pending_init.remove(&ns);
                    if pending_init.is_empty() {
                        flushed_initial = true;
                        if !flush_multi_ns_initial(
                            &cluster_id,
                            &kind,
                            &mut initial_records,
                            &mut deferred_deltas,
                            &tx,
                            &cancel,
                        )
                        .await
                        {
                            cancel.cancel();
                            join_set.abort_all();
                            return;
                        }
                    }
                } else if !records.is_empty()
                    && !send_watch_item(
                        &tx,
                        Ok(WatchBatch {
                            cluster_id: cluster_id.clone(),
                            kind: kind.clone(),
                            is_reset: false,
                            upserts: records,
                            deletes: Vec::new(),
                        }),
                        &cancel,
                    )
                    .await
                {
                    break;
                }
            }
            SubMsg::InitSettled { ns } => {
                if !flushed_initial {
                    pending_init.remove(&ns);
                    if pending_init.is_empty() {
                        flushed_initial = true;
                        if !flush_multi_ns_initial(
                            &cluster_id,
                            &kind,
                            &mut initial_records,
                            &mut deferred_deltas,
                            &tx,
                            &cancel,
                        )
                        .await
                        {
                            cancel.cancel();
                            join_set.abort_all();
                            return;
                        }
                    }
                }
            }
            SubMsg::Delta(batch) => {
                if !flushed_initial {
                    deferred_delta_items = deferred_delta_items
                        .saturating_add(batch.upserts.len())
                        .saturating_add(batch.deletes.len());
                    deferred_deltas.push(batch);
                    if deferred_deltas.len() >= MAX_DEFERRED_DELTAS
                        || deferred_delta_items >= MAX_DEFERRED_DELTA_ITEMS
                    {
                        tracing::debug!(
                            cluster = %cluster_id,
                            resource = %ar.plural,
                            buffered_batches = deferred_deltas.len(),
                            buffered_items = deferred_delta_items,
                            pending_namespaces = pending_init.len(),
                            "multi-namespace watch deferred delta buffer reached cap; flushing initial snapshot early"
                        );
                        flushed_initial = true;
                        pending_init.clear();
                        deferred_delta_items = 0;
                        if !flush_multi_ns_initial(
                            &cluster_id,
                            &kind,
                            &mut initial_records,
                            &mut deferred_deltas,
                            &tx,
                            &cancel,
                        )
                        .await
                        {
                            cancel.cancel();
                            join_set.abort_all();
                            return;
                        }
                    }
                } else if !send_watch_item(&tx, Ok(batch), &cancel).await {
                    break;
                }
            }
            SubMsg::Err(err) => {
                let halt = is_sign_in_error(&err);
                if !send_watch_item(&tx, Err(err), &cancel).await || halt {
                    break;
                }
            }
        }
    }

    cancel.cancel();
    join_set.abort_all();
}

#[allow(clippy::too_many_arguments)]
async fn run_namespaced_fallback_loop(
    cluster_id: ClusterId,
    client: Client,
    ar: ApiResource,
    kind: ResourceKindRef,
    printer_columns: Vec<PrinterColumnSpec>,
    namespaces: Vec<String>,
    tx: mpsc::Sender<Result<WatchBatch, AppError>>,
    cancel: CancellationToken,
) {
    // Fast-path for a single fallback namespace (e.g. developer RBAC scoped to `team-payments`):
    // run a real live namespace-scoped watcher so ADDED/MODIFIED/DELETED events stream in real time.
    if namespaces.len() == 1 {
        let ns = &namespaces[0];
        let api: Api<DynamicObject> = Api::namespaced_with(client, ns, &ar);
        let raw_stream = watcher::watcher(api, default_watcher_config());
        let mut stream = std::pin::pin!(raw_stream);
        let mut init_buffer: Vec<ResourceRecord> = Vec::new();
        let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
        let mut has_completed_initial_load = false;
        let mut sent_first_init_chunk = false;
        let mut backoff_ms: u64 = 500;
        let mut consecutive_transient_errors: u32 = 0;

        loop {
            let next_event = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                ev = stream.next() => ev,
            };
            let Some(event_result) = next_event else {
                break;
            };
            match event_result {
                Ok(WatcherEvent::Init) => {
                    init_buffer.clear();
                    if !has_completed_initial_load {
                        known_rvs.clear();
                        sent_first_init_chunk = false;
                    }
                    backoff_ms = 500;
                }
                Ok(WatcherEvent::InitApply(obj)) => {
                    let mut rec =
                        project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                    strip_summary_managed_fields(&mut rec);
                    if !has_completed_initial_load {
                        known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                        init_buffer.push(rec);
                        if init_buffer.len() >= INITIAL_CHUNK_SIZE {
                            let chunk = std::mem::take(&mut init_buffer);
                            let is_reset = !sent_first_init_chunk;
                            sent_first_init_chunk = true;
                            if !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset,
                                    upserts: chunk,
                                    deletes: Vec::new(),
                                }),
                                &cancel,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    } else {
                        init_buffer.push(rec);
                    }
                }
                Ok(WatcherEvent::InitDone) => {
                    backoff_ms = 500;
                    consecutive_transient_errors = 0;
                    if !has_completed_initial_load {
                        has_completed_initial_load = true;
                        if !init_buffer.is_empty() || !sent_first_init_chunk {
                            let chunk = std::mem::take(&mut init_buffer);
                            let is_reset = !sent_first_init_chunk;
                            if !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset,
                                    upserts: chunk,
                                    deletes: Vec::new(),
                                }),
                                &cancel,
                            )
                            .await
                            {
                                break;
                            }
                        }
                    } else {
                        let mut next_rvs = HashMap::with_capacity(init_buffer.len());
                        let mut upserts = Vec::new();
                        for rec in init_buffer.drain(..) {
                            next_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                            let unchanged = known_rvs
                                .get(&rec.key.uid)
                                .is_some_and(|rv| !rv.is_empty() && rv == &rec.resource_version);
                            if !unchanged {
                                upserts.push(rec);
                            }
                        }
                        let deletes: Vec<ResourceUid> = known_rvs
                            .keys()
                            .filter(|uid| !next_rvs.contains_key(*uid))
                            .cloned()
                            .collect();
                        known_rvs = next_rvs;
                        if (!upserts.is_empty() || !deletes.is_empty())
                            && !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset: false,
                                    upserts,
                                    deletes,
                                }),
                                &cancel,
                            )
                            .await
                        {
                            break;
                        }
                    }
                    init_buffer.clear();
                    init_buffer.shrink_to(0);
                }
                Ok(WatcherEvent::Apply(obj)) => {
                    backoff_ms = 500;
                    consecutive_transient_errors = 0;
                    let mut rec =
                        project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                    strip_summary_managed_fields(&mut rec);
                    known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                    if !send_watch_item(
                        &tx,
                        Ok(WatchBatch {
                            cluster_id: cluster_id.clone(),
                            kind: kind.clone(),
                            is_reset: false,
                            upserts: vec![rec],
                            deletes: Vec::new(),
                        }),
                        &cancel,
                    )
                    .await
                    {
                        break;
                    }
                }
                Ok(WatcherEvent::Delete(obj)) => {
                    backoff_ms = 500;
                    consecutive_transient_errors = 0;
                    let rec = project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                    let uid = rec.key.uid;
                    known_rvs.remove(&uid);
                    if !send_watch_item(
                        &tx,
                        Ok(WatchBatch {
                            cluster_id: cluster_id.clone(),
                            kind: kind.clone(),
                            is_reset: false,
                            upserts: Vec::new(),
                            deletes: vec![uid],
                        }),
                        &cancel,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(watch_err) => {
                    if is_watch_gone_410(&watch_err) {
                        tracing::debug!(
                            cluster = %cluster_id,
                            resource = %ar.plural,
                            error = %watch_err,
                            "namespaced watch received 410 Gone (etcd compaction); relisting silently"
                        );
                        backoff_ms = 500;
                        continue;
                    }
                    let app_err = classify_watcher_error(&ar.plural, &watch_err);
                    let halt = is_sign_in_error(&app_err) || app_err.kind == ErrorKind::Forbidden;
                    let suppress_transient = is_transient_transport_error(&app_err)
                        && !(is_timeout_error(&app_err) && !has_completed_initial_load);
                    if suppress_transient {
                        consecutive_transient_errors =
                            consecutive_transient_errors.saturating_add(1);
                        if consecutive_transient_errors < TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD {
                            tracing::debug!(
                                cluster = %cluster_id,
                                resource = %ar.plural,
                                attempt = consecutive_transient_errors,
                                threshold = TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD,
                                error = %app_err.message,
                                "namespaced watch transport error; retrying silently with backoff"
                            );
                        } else if !send_watch_item(&tx, Err(app_err), &cancel).await {
                            break;
                        }
                    } else {
                        consecutive_transient_errors = 0;
                        if !send_watch_item(&tx, Err(app_err), &cancel).await || halt {
                            break;
                        }
                    }
                    let delay = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(30_000);
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
        return;
    }

    // Multi-namespace fallback: bounded 16-concurrency list across all allowed namespaces with
    // periodic refresh and exponential error backoff until cancelled.
    let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
    let mut is_initial = true;
    let mut error_backoff_secs: u64 = 10;
    let mut consecutive_transient_errors: u32 = 0;
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_NAMESPACE_LISTS));

    loop {
        if cancel.is_cancelled() {
            break;
        }
        let mut join_set = JoinSet::new();
        for ns in &namespaces {
            let permit_sem = Arc::clone(&semaphore);
            let client = client.clone();
            let ar = ar.clone();
            let ns = ns.clone();
            let cluster_id = cluster_id.clone();
            let kind_cloned = kind.clone();
            let cols = printer_columns.clone();

            join_set.spawn(async move {
                let _permit = permit_sem
                    .acquire_owned()
                    .await
                    .map_err(|_| AppError::cancelled())?;
                list_namespace_paginated(client, ar, ns, cluster_id, kind_cloned, cols, true).await
            });
        }

        let mut records = Vec::new();
        let mut list_err: Option<AppError> = None;
        let mut cancelled = false;
        loop {
            let next_res = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    cancelled = true;
                    break;
                }
                res = join_set.join_next() => res,
            };
            let Some(res) = next_res else {
                break;
            };
            match res {
                Ok(Ok(chunk)) => records.extend(chunk),
                Ok(Err(err)) => {
                    list_err = Some(err);
                    join_set.abort_all();
                    break;
                }
                Err(err) => {
                    list_err = Some(AppError::internal(format!(
                        "namespace fallback list task failed: {err}"
                    )));
                    join_set.abort_all();
                    break;
                }
            }
        }
        if cancelled {
            join_set.abort_all();
            break;
        }

        let sleep_secs = if let Some(err) = list_err {
            let halt = is_sign_in_error(&err) || err.kind == ErrorKind::Forbidden;
            let suppress_transient =
                is_transient_transport_error(&err) && !(is_timeout_error(&err) && is_initial);
            if suppress_transient {
                consecutive_transient_errors = consecutive_transient_errors.saturating_add(1);
                if consecutive_transient_errors < TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD {
                    tracing::debug!(
                        cluster = %cluster_id,
                        resource = %ar.plural,
                        attempt = consecutive_transient_errors,
                        threshold = TRANSIENT_WATCH_ERROR_REPORT_THRESHOLD,
                        error = %err.message,
                        "multi-namespace fallback list transport error; retrying silently with backoff"
                    );
                } else if !send_watch_item(&tx, Err(err), &cancel).await {
                    break;
                }
            } else {
                consecutive_transient_errors = 0;
                if !send_watch_item(&tx, Err(err), &cancel).await || halt {
                    break;
                }
            }
            let delay = error_backoff_secs;
            error_backoff_secs = (error_backoff_secs.saturating_mul(2)).min(60);
            delay
        } else {
            error_backoff_secs = 10;
            consecutive_transient_errors = 0;
            if is_initial {
                is_initial = false;
                known_rvs.clear();
                for rec in &records {
                    known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                }
                if records.is_empty() {
                    if !send_watch_item(
                        &tx,
                        Ok(WatchBatch {
                            cluster_id: cluster_id.clone(),
                            kind: kind.clone(),
                            is_reset: true,
                            upserts: Vec::new(),
                            deletes: Vec::new(),
                        }),
                        &cancel,
                    )
                    .await
                    {
                        break;
                    }
                } else {
                    let mut idx = 0usize;
                    while !records.is_empty() {
                        let take = records.len().min(INITIAL_CHUNK_SIZE);
                        let chunk: Vec<ResourceRecord> = records.drain(..take).collect();
                        if !send_watch_item(
                            &tx,
                            Ok(WatchBatch {
                                cluster_id: cluster_id.clone(),
                                kind: kind.clone(),
                                is_reset: idx == 0,
                                upserts: chunk,
                                deletes: Vec::new(),
                            }),
                            &cancel,
                        )
                        .await
                        {
                            return;
                        }
                        idx += 1;
                    }
                }
            } else {
                let mut next_rvs = HashMap::with_capacity(records.len());
                let mut upserts = Vec::new();
                for rec in records {
                    next_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                    let unchanged = known_rvs
                        .get(&rec.key.uid)
                        .is_some_and(|rv| !rv.is_empty() && rv == &rec.resource_version);
                    if !unchanged {
                        upserts.push(rec);
                    }
                }
                let deletes: Vec<ResourceUid> = known_rvs
                    .keys()
                    .filter(|uid| !next_rvs.contains_key(*uid))
                    .cloned()
                    .collect();
                known_rvs = next_rvs;
                if (!upserts.is_empty() || !deletes.is_empty())
                    && !send_watch_item(
                        &tx,
                        Ok(WatchBatch {
                            cluster_id: cluster_id.clone(),
                            kind: kind.clone(),
                            is_reset: false,
                            upserts,
                            deletes,
                        }),
                        &cancel,
                    )
                    .await
                {
                    break;
                }
            }
            10
        };

        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
        }
    }
}

fn classify_watcher_error(resource: &str, err: &watcher::Error) -> AppError {
    match err {
        watcher::Error::InitialListFailed(kube_err)
        | watcher::Error::WatchStartFailed(kube_err)
        | watcher::Error::WatchFailed(kube_err) => {
            map_kube_error(&format!("watch {resource}"), kube_err)
        }
        watcher::Error::WatchError(status) => {
            let kind = match status.code {
                401 => ErrorKind::SignInNeeded,
                403 => ErrorKind::Forbidden,
                404 => ErrorKind::NotFound,
                _ => ErrorKind::Network,
            };
            AppError::new(
                kind,
                format!("watch {resource}: {} ({})", status.message, status.code),
            )
        }
        watcher::Error::NoResourceVersion => AppError::new(
            ErrorKind::Validation,
            format!("watch {resource}: server omitted metadata.resourceVersion"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn classifies_transient_watch_transport_errors_conservatively() {
        for msg in [
            "watch deployments: client error (SendRequest)",
            "watch pods: connection reset by peer (os error 54)",
            "watch pods: h2 protocol error: GOAWAY",
            "watch pods: Broken pipe (os error 32)",
            "watch pods: connection closed before message completed",
            "watch pods: operation timed out",
            "watch pods: eof in poll: UnexpectedEof",
            "watch pods: incomplete message",
        ] {
            let err = AppError::new(ErrorKind::Network, msg);
            assert!(
                is_transient_transport_error(&err),
                "expected transient for: {msg}"
            );
        }

        for (kind, msg) in [
            (ErrorKind::SignInNeeded, "watch pods: token expired"),
            (ErrorKind::Auth, "watch pods: client error (SendRequest)"),
            (ErrorKind::Forbidden, "watch pods: forbidden (403)"),
            (ErrorKind::NotFound, "watch pods: not found (404)"),
            (
                ErrorKind::Validation,
                "watch pods: server omitted metadata.resourceVersion",
            ),
            (ErrorKind::Network, "watch pods: dns lookup failed"),
        ] {
            let err = AppError::new(kind, msg);
            assert!(
                !is_transient_transport_error(&err),
                "expected non-transient for: {kind:?} {msg}"
            );
        }

        assert!(is_timeout_error(&AppError::new(
            ErrorKind::Network,
            "watch pods: operation timed out"
        )));
        assert!(!is_timeout_error(&AppError::new(
            ErrorKind::Network,
            "watch pods: client error (SendRequest)"
        )));
    }

    #[tokio::test]
    async fn reflector_retries_silently_on_transient_drops_then_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                drop(stream.read(&mut req_buf).await);
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&req_buf);
                if n < 2 {
                    // Drop the connection abruptly to simulate idle HTTP/2 / proxy disconnect.
                    drop(stream);
                    continue;
                }
                if req.contains("watch=true") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
                    drop(stream.write_all(resp.as_bytes()).await);
                    drop(stream.flush().await);
                    break;
                }
                let body = r#"{"apiVersion":"apps/v1","kind":"DeploymentList","metadata":{"resourceVersion":"10"},"items":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
                drop(stream.flush().await);
            }
        });

        let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = Client::try_from(cfg).unwrap();
        let discovery = DiscoveryCache::default();
        let manager = WatchManager::new(ClusterId::new("test-transient-watch"));
        let cancel = CancellationToken::new();
        let (_key, mut stream) = manager.watch_stream(
            client,
            &discovery,
            ResourceKindRef::deployment(),
            None,
            cancel.clone(),
        );

        let first = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("watch should recover within timeout")
            .expect("watch stream should emit initial batch");
        assert!(
            first.is_ok(),
            "first two transient drops must retry silently, got: {first:?}"
        );
        assert!(first.unwrap().is_reset);
        assert!(attempts.load(Ordering::SeqCst) >= 3);

        cancel.cancel();
        manager.stop_all();
        srv.abort();
    }

    #[test]
    fn normalize_watch_namespaces_dedups_and_sorts() {
        assert_eq!(
            normalize_watch_namespaces(None, Vec::new()),
            WatchNamespaceScope::All
        );
        assert_eq!(
            normalize_watch_namespaces(Some("  ".to_owned()), vec![String::new()]),
            WatchNamespaceScope::All
        );
        assert_eq!(
            normalize_watch_namespaces(Some("payments".to_owned()), Vec::new()),
            WatchNamespaceScope::Single("payments".to_owned())
        );
        assert_eq!(
            normalize_watch_namespaces(None, vec!["payments".to_owned()]),
            WatchNamespaceScope::Single("payments".to_owned())
        );
        assert_eq!(
            normalize_watch_namespaces(
                Some("zeta".to_owned()),
                vec!["alpha".to_owned(), "zeta".to_owned(), " beta ".to_owned(),]
            ),
            WatchNamespaceScope::Multiple(vec![
                "alpha".to_owned(),
                "beta".to_owned(),
                "zeta".to_owned(),
            ])
        );
    }

    #[tokio::test]
    async fn multi_namespace_watch_lists_only_selected_namespaces_and_never_cluster_wide() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requested_paths = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let paths_srv = Arc::clone(&requested_paths);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                paths_srv.lock().unwrap().push(path.to_owned());

                if path.contains("watch=true") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
                    drop(stream.write_all(resp.as_bytes()).await);
                    drop(stream.flush().await);
                    continue;
                }
                let body = if path.starts_with("/api/v1/namespaces/ns-a/pods") {
                    r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"ns-a","uid":"uid-a","resourceVersion":"1"},"status":{"phase":"Running"}}]}"#
                } else if path.starts_with("/api/v1/namespaces/ns-b/pods") {
                    r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"2"},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"ns-b","uid":"uid-b","resourceVersion":"2"},"status":{"phase":"Running"}}]}"#
                } else {
                    r#"{"apiVersion":"v1","kind":"Status","status":"Failure","message":"forbidden cluster-wide list","reason":"Forbidden","code":403}"#
                };
                let status = if body.contains("\"code\":403") {
                    "403 Forbidden"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
                drop(stream.flush().await);
            }
        });

        let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = Client::try_from(cfg).unwrap();
        let discovery = DiscoveryCache::default();
        let manager = WatchManager::new(ClusterId::new("test-multi-ns"));
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(16);
        let key = manager.start_watch_namespaces_with_exit_token(
            client,
            &discovery,
            ResourceKindRef::pod(),
            None,
            vec!["ns-b".to_owned(), "ns-a".to_owned()],
            tx,
            cancel.clone(),
            None,
        );
        assert_eq!(key.namespace.as_deref(), Some("ns:ns-a,ns-b"));

        let batch = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("multi-ns watch must emit initial batch")
            .expect("channel must stay open")
            .expect("multi-ns watch must succeed");
        assert!(batch.is_reset);
        let mut names: Vec<String> = batch.upserts.iter().map(|r| r.key.name.clone()).collect();
        names.sort();
        assert_eq!(names, vec!["pod-a".to_owned(), "pod-b".to_owned()]);

        let paths = requested_paths.lock().unwrap();
        assert!(
            paths
                .iter()
                .any(|p| p.starts_with("/api/v1/namespaces/ns-a/pods")),
            "expected ns-a request, got: {paths:?}"
        );
        assert!(
            paths
                .iter()
                .any(|p| p.starts_with("/api/v1/namespaces/ns-b/pods")),
            "expected ns-b request, got: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.starts_with("/api/v1/pods")),
            "multi-namespace watch must NEVER call cluster-wide /api/v1/pods: {paths:?}"
        );

        cancel.cancel();
        manager.stop_all();
        srv.abort();
    }
}
