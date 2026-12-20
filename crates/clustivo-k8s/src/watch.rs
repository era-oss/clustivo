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
use kube::runtime::reflector::{self, Store};
use kube::runtime::watcher::{self, Event as WatcherEvent};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::discovery::{DiscoveryCache, PrinterColumnSpec};
use crate::error::{is_sign_in_error, map_kube_error};
use crate::projection::project_dynamic_object;

/// Maximum rows emitted per initial-load chunk so UI tables remain responsive at 100k+ rows.
pub const INITIAL_CHUNK_SIZE: usize = 2_000;
/// Maximum concurrent namespace-scoped `list` requests when cluster-wide list returns `403`.
pub const MAX_CONCURRENT_NAMESPACE_LISTS: usize = 16;

/// Delta or reset batch emitted by a [`WatchManager`] subscription.
#[derive(Clone, Debug)]
pub struct WatchBatch {
    pub cluster_id: ClusterId,
    pub kind: ResourceKindRef,
    pub is_reset: bool,
    pub upserts: Vec<ResourceRecord>,
    pub deletes: Vec<ResourceUid>,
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
    store: Store<DynamicObject>,
    kind: ResourceKindRef,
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
        let key = WatchKey {
            kind_canonical: kind.canonical_key(),
            namespace: namespace.clone(),
        };
        let watch_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);

        let (ar, printer_columns) = discovery.api_resource_for(&kind);
        let writer = reflector::store::Writer::<DynamicObject>::new(ar.clone());
        let store = writer.as_reader();
        let cancel = parent_cancel.child_token();

        // Atomically insert and cancel any previously registered watch for the exact same key.
        if let Some(prev) = self.watches.insert(
            key.clone(),
            ActiveWatch {
                watch_gen,
                cancel: cancel.clone(),
                store,
                kind: kind.clone(),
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
            run_reflector_loop(
                cluster_id,
                client,
                ar,
                kind,
                namespace,
                printer_columns,
                writer,
                tx,
                cancel,
                fallback_namespaces,
            )
            .await;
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
    #[must_use]
    pub fn cached_records(
        &self,
        kind: &ResourceKindRef,
        namespace: Option<&str>,
    ) -> Vec<ResourceRecord> {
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
                project_dynamic_object(&self.cluster_id, &entry.kind, &obj, &entry.printer_columns)
            })
            .collect()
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
                let api: Api<DynamicObject> = Api::namespaced_with(client, &ns, &ar);
                match api.list(&ListParams::default()).await {
                    Ok(list) => Ok(list
                        .items
                        .iter()
                        .map(|obj| project_dynamic_object(&cluster_id, &kind_cloned, obj, &cols))
                        .collect::<Vec<_>>()),
                    Err(kube::Error::Api(status)) if status.code == 403 => {
                        // Skip individually forbidden namespaces gracefully.
                        Ok(Vec::new())
                    }
                    Err(err) => Err(map_kube_error(&format!("list {ns}/{}", ar.plural), &err)),
                }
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
    if let Some(root) = rec
        .summary_json
        .as_mut()
        .and_then(serde_json::Value::as_object_mut)
    {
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
    writer: reflector::store::Writer<DynamicObject>,
    tx: mpsc::Sender<Result<WatchBatch, AppError>>,
    cancel: CancellationToken,
    fallback_namespaces: Arc<RwLock<Vec<String>>>,
) {
    let is_all_namespaces = namespace.as_deref().is_none_or(str::is_empty);
    let api: Api<DynamicObject> = match (&namespace, kind.namespaced) {
        (Some(ns), true) if !ns.is_empty() => Api::namespaced_with(client.clone(), ns, &ar),
        _ => Api::all_with(client.clone(), &ar),
    };

    let raw_stream = watcher::watcher(api, watcher::Config::default());
    let mut reflected = std::pin::pin!(reflector::reflector(writer, raw_stream));

    let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
    let mut init_buffer: Vec<ResourceRecord> = Vec::new();
    let mut has_completed_initial_load = false;
    let mut backoff_ms: u64 = 500;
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
                backoff_ms = 500;
            }
            Ok(WatcherEvent::InitApply(obj)) => {
                let mut rec = project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                strip_summary_managed_fields(&mut rec);
                init_buffer.push(rec);
            }
            Ok(WatcherEvent::InitDone) => {
                backoff_ms = 500;
                if !has_completed_initial_load {
                    has_completed_initial_load = true;
                    known_rvs.clear();
                    for rec in &init_buffer {
                        known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                    }

                    if init_buffer.is_empty() {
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
                        for (idx, chunk) in init_buffer.chunks(INITIAL_CHUNK_SIZE).enumerate() {
                            if !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset: idx == 0,
                                    upserts: chunk.to_vec(),
                                    deletes: Vec::new(),
                                }),
                                &cancel,
                            )
                            .await
                            {
                                return;
                            }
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
                        for chunk in upserts.chunks(INITIAL_CHUNK_SIZE) {
                            let batch_deletes = std::mem::take(&mut pending_deletes);
                            if !send_watch_item(
                                &tx,
                                Ok(WatchBatch {
                                    cluster_id: cluster_id.clone(),
                                    kind: kind.clone(),
                                    is_reset: false,
                                    upserts: chunk.to_vec(),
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
            }
            Ok(WatcherEvent::Apply(obj)) => {
                backoff_ms = 500;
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
                if !send_watch_item(&tx, Err(app_err), &cancel).await || halt {
                    break;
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
        let raw_stream = watcher::watcher(api, watcher::Config::default());
        let mut stream = std::pin::pin!(raw_stream);
        let mut init_buffer: Vec<ResourceRecord> = Vec::new();
        let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
        let mut has_completed_initial_load = false;
        let mut backoff_ms: u64 = 500;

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
                    let mut rec =
                        project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
                    if let Some(meta) = rec
                        .summary_json
                        .as_mut()
                        .and_then(serde_json::Value::as_object_mut)
                    {
                        meta.remove("managedFields");
                    }
                    init_buffer.push(rec);
                }
                Ok(WatcherEvent::InitDone) => {
                    backoff_ms = 500;
                    if !has_completed_initial_load {
                        has_completed_initial_load = true;
                        known_rvs.clear();
                        for rec in &init_buffer {
                            known_rvs.insert(rec.key.uid.clone(), rec.resource_version.clone());
                        }
                        if init_buffer.is_empty() {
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
                            for (idx, chunk) in init_buffer.chunks(INITIAL_CHUNK_SIZE).enumerate() {
                                if !send_watch_item(
                                    &tx,
                                    Ok(WatchBatch {
                                        cluster_id: cluster_id.clone(),
                                        kind: kind.clone(),
                                        is_reset: idx == 0,
                                        upserts: chunk.to_vec(),
                                        deletes: Vec::new(),
                                    }),
                                    &cancel,
                                )
                                .await
                                {
                                    return;
                                }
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
                }
                Ok(WatcherEvent::Apply(obj)) => {
                    backoff_ms = 500;
                    let rec = project_dynamic_object(&cluster_id, &kind, &obj, &printer_columns);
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
                        backoff_ms = 500;
                        continue;
                    }
                    let app_err = classify_watcher_error(&ar.plural, &watch_err);
                    let halt = is_sign_in_error(&app_err) || app_err.kind == ErrorKind::Forbidden;
                    if !send_watch_item(&tx, Err(app_err), &cancel).await || halt {
                        break;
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
    // periodic refresh until cancelled.
    let mut known_rvs: HashMap<ResourceUid, String> = HashMap::new();
    let mut is_initial = true;

    loop {
        if cancel.is_cancelled() {
            break;
        }
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_NAMESPACE_LISTS));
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
                let api: Api<DynamicObject> = Api::namespaced_with(client, &ns, &ar);
                match api.list(&ListParams::default()).await {
                    Ok(list) => Ok(list
                        .items
                        .iter()
                        .map(|obj| project_dynamic_object(&cluster_id, &kind_cloned, obj, &cols))
                        .collect::<Vec<_>>()),
                    Err(kube::Error::Api(status)) if status.code == 403 => Ok(Vec::new()),
                    Err(err) => Err(map_kube_error(&format!("list {ns}/{}", ar.plural), &err)),
                }
            });
        }

        let mut records = Vec::new();
        let mut list_err: Option<AppError> = None;
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(chunk)) => records.extend(chunk),
                Ok(Err(err)) => {
                    list_err = Some(err);
                    break;
                }
                Err(err) => {
                    list_err = Some(AppError::internal(format!(
                        "namespace fallback list task failed: {err}"
                    )));
                    break;
                }
            }
        }

        if let Some(err) = list_err {
            let halt = is_sign_in_error(&err) || err.kind == ErrorKind::Forbidden;
            if !send_watch_item(&tx, Err(err), &cancel).await || halt {
                break;
            }
        } else if is_initial {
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
                for (idx, chunk) in records.chunks(INITIAL_CHUNK_SIZE).enumerate() {
                    if !send_watch_item(
                        &tx,
                        Ok(WatchBatch {
                            cluster_id: cluster_id.clone(),
                            kind: kind.clone(),
                            is_reset: idx == 0,
                            upserts: chunk.to_vec(),
                            deletes: Vec::new(),
                        }),
                        &cancel,
                    )
                    .await
                    {
                        return;
                    }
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

        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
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
