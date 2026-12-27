//! Pure-Rust, zero-I/O Dive-style OCI image layer & bloat analysis engine (`P0-2`).
//!
//! Replays unpacked [`OciImageParsedData`] layers sequentially onto an in-memory virtual
//! filesystem, accurately applying OCI whiteouts (`.wh.<name>` and `.wh..wh..opq`), computing
//! per-layer added/overwritten/whiteout metrics, duplicate-file bloat, Dive efficiency score
//! (`0.0..=100.0`), root-user risk flag, and bounded read-only directory trees.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use clustivo_types::{
    DuplicateFileGroup, ImageFsChangeKind, ImageFsNode, ImageLayerInspectionReport,
    OciImageParsedData, OciLayerRaw, OciLayerSummary,
};

/// Maximum nodes emitted into [`ImageLayerInspectionReport::root_tree`] to keep the UI smooth.
pub const MAX_TREE_NODES: usize = 2_000;

/// Maximum per-layer diff entries emitted into [`ImageLayerInspectionReport::layer_diff_entries`].
pub const MAX_LAYER_DIFF_ENTRIES: usize = 250;

/// Maximum allowed POSIX path segment depth during normalization.
pub const MAX_PATH_DEPTH: usize = 64;

/// Maximum duplicate-file groups returned in [`ImageLayerInspectionReport::duplicate_files`].
pub const MAX_DUPLICATE_GROUPS: usize = 100;

/// Hard upper bound on distinct VFS entries retained in memory during layer replay.
pub const MAX_VFS_ENTRIES: usize = 100_000;

const OPAQUE_WHITEOUT_NAME: &str = ".wh..wh..opq";
const WHITEOUT_PREFIX: &str = ".wh.";
const AUFS_META_PREFIX: &str = ".wh..wh.";

#[derive(Clone, Debug)]
struct VfsEntry {
    size_bytes: u64,
    mode: u32,
    is_dir: bool,
    is_symlink: bool,
    link_target: Option<String>,
    content_sha256: String,
    introduced_layer_idx: usize,
    introduced_ordinal: usize,
    last_change: ImageFsChangeKind,
}

#[derive(Clone, Debug)]
struct TreeNodeBuilder {
    path: String,
    name: String,
    is_dir: bool,
    size_bytes: u64,
    mode: u32,
    change_in_layer: ImageFsChangeKind,
    introduced_layer_idx: usize,
    link_target: Option<String>,
    children: Vec<String>,
}

/// Pure-Rust Dive-style OCI image layer analyzer.
///
/// Replays layers in ascending `layer.index` order onto an in-memory VFS, resolving OCI
/// explicit (`.wh.<name>`) and opaque (`.wh..wh..opq`) whiteouts, computing overwritten,
/// whiteout, and duplicate-file wasted bytes, Dive efficiency score (`0.0..=100.0`), root-user
/// warning, and bounded read-only file trees.
///
/// Guards against malformed paths, path traversal (`..`), NUL bytes, excessive nesting depth,
/// and excessive entry counts without panicking.
#[must_use]
pub fn analyze_oci_image_layers(
    parsed: &OciImageParsedData,
    now_epoch_ms: i64,
) -> ImageLayerInspectionReport {
    let mut ordered_layers: Vec<&OciLayerRaw> = parsed.layers.iter().collect();
    ordered_layers.sort_by_key(|layer| layer.index);

    let mut vfs: BTreeMap<String, VfsEntry> = BTreeMap::new();
    let mut layer_summaries: Vec<OciLayerSummary> = Vec::with_capacity(ordered_layers.len());
    let mut layer_diff_entries: Vec<Vec<ImageFsNode>> = Vec::with_capacity(ordered_layers.len());

    let mut total_compressed_bytes: u64 = 0;
    let mut total_uncompressed_bytes: u64 = 0;
    let mut total_overwritten_bytes: u64 = 0;
    let mut total_whiteout_bytes: u64 = 0;
    let mut rejected_paths_count: usize = 0;
    let mut vfs_cap_skipped_count: usize = 0;
    let mut truncated_diff_layers: usize = 0;

    for (ordinal, layer) in ordered_layers.iter().enumerate() {
        total_compressed_bytes = total_compressed_bytes.saturating_add(layer.compressed_bytes);

        let mut summary = OciLayerSummary {
            index: layer.index,
            digest: layer.digest.clone(),
            media_type: layer.media_type.clone(),
            created_by: layer.created_by.clone(),
            compressed_bytes: layer.compressed_bytes,
            uncompressed_bytes: 0,
            added_bytes: 0,
            overwritten_bytes: 0,
            whiteout_bytes: 0,
            files_added: 0,
            files_modified: 0,
            files_removed: 0,
            empty_layer: layer.empty_layer,
            decompression_skipped_reason: layer.decompression_skipped_reason.clone(),
        };

        let mut diffs: Vec<ImageFsNode> = Vec::new();
        let mut opaque_dirs: Vec<String> = Vec::new();
        let mut explicit_whiteouts: Vec<String> = Vec::new();

        // Pre-normalize entries once so all 3 passes share validated paths.
        let mut regular_entries: Vec<(String, &clustivo_types::OciLayerTarEntry)> = Vec::new();
        for entry in &layer.entries {
            let Some(normalized) = normalize_oci_path(&entry.path) else {
                rejected_paths_count = rejected_paths_count.saturating_add(1);
                continue;
            };
            if normalized.is_empty() {
                // Root directory header (e.g. ".", "./", "/").
                continue;
            }

            let (parent, name) = split_parent_and_name(&normalized);
            if name == OPAQUE_WHITEOUT_NAME {
                opaque_dirs.push(parent.to_owned());
            } else if name.starts_with(AUFS_META_PREFIX) {
                // Ignore AUFS internal metadata markers other than `.wh..wh..opq`.
                continue;
            } else if let Some(target_name) = name.strip_prefix(WHITEOUT_PREFIX) {
                if !target_name.is_empty() {
                    let target_path = if parent.is_empty() {
                        target_name.to_owned()
                    } else {
                        format!("{parent}/{target_name}")
                    };
                    explicit_whiteouts.push(target_path);
                }
            } else {
                regular_entries.push((normalized, entry));
            }
        }

        // Deduplicate whiteout targets deterministically.
        opaque_dirs.sort();
        opaque_dirs.dedup();
        explicit_whiteouts.sort();
        explicit_whiteouts.dedup();

        // Pass 1: Opaque directory whiteouts (`.wh..wh..opq`).
        // Removes every descendant of `<parent>` introduced by earlier layers, keeping `<parent>` itself.
        for opaque_parent in opaque_dirs {
            let keys_to_remove: Vec<String> = if opaque_parent.is_empty() {
                vfs.iter()
                    .filter(|(_, existing)| existing.introduced_ordinal < ordinal)
                    .map(|(k, _)| k.clone())
                    .collect()
            } else {
                let prefix = format!("{opaque_parent}/");
                vfs.range(prefix.clone()..)
                    .take_while(|(k, _)| k.starts_with(&prefix))
                    .filter(|(_, existing)| existing.introduced_ordinal < ordinal)
                    .map(|(k, _)| k.clone())
                    .collect()
            };
            for key in keys_to_remove {
                if let Some(removed) = vfs.remove(&key) {
                    apply_removal(&key, &removed, layer.index, &mut summary, &mut diffs);
                }
            }
        }

        // Pass 2: Explicit whiteouts (`.wh.<target>`).
        // Removes `<target>` and any subtree `<target>/*` introduced by earlier layers.
        for target_path in explicit_whiteouts {
            let prefix = format!("{target_path}/");
            let mut keys_to_remove: Vec<String> = Vec::new();
            if let Some(existing) = vfs.get(&target_path)
                && existing.introduced_ordinal < ordinal
            {
                keys_to_remove.push(target_path.clone());
            }
            for (k, existing) in vfs.range(prefix.clone()..) {
                if !k.starts_with(&prefix) {
                    break;
                }
                if existing.introduced_ordinal < ordinal {
                    keys_to_remove.push(k.clone());
                }
            }
            for key in keys_to_remove {
                if let Some(removed) = vfs.remove(&key) {
                    apply_removal(&key, &removed, layer.index, &mut summary, &mut diffs);
                }
            }
        }

        // Pass 3: Regular files, directories, and symlinks.
        for (normalized, entry) in regular_entries {
            let entry_payload_bytes = if entry.is_dir { 0 } else { entry.size_bytes };
            summary.uncompressed_bytes = summary
                .uncompressed_bytes
                .saturating_add(entry_payload_bytes);

            // Ensure parent directories exist in the VFS without overwriting real metadata.
            ensure_parent_dirs(
                &normalized,
                layer.index,
                ordinal,
                &mut vfs,
                &mut vfs_cap_skipped_count,
            );

            let new_entry = VfsEntry {
                size_bytes: entry_payload_bytes,
                mode: entry.mode,
                is_dir: entry.is_dir,
                is_symlink: entry.is_symlink,
                link_target: entry.link_target.clone(),
                content_sha256: if entry.is_dir || entry.is_symlink {
                    String::new()
                } else {
                    entry.content_sha256.clone()
                },
                introduced_layer_idx: layer.index,
                introduced_ordinal: ordinal,
                last_change: ImageFsChangeKind::Added,
            };

            if let Some(existing) = vfs.get(&normalized).cloned() {
                if existing.introduced_ordinal < ordinal {
                    // Repeated directory headers across tar layers are not treated as bloat.
                    if existing.is_dir && new_entry.is_dir {
                        if let Some(slot) = vfs.get_mut(&normalized) {
                            slot.mode = new_entry.mode;
                        }
                        continue;
                    }

                    if !existing.is_dir && !existing.is_symlink {
                        summary.overwritten_bytes = summary
                            .overwritten_bytes
                            .saturating_add(existing.size_bytes);
                    }

                    // If replacing a directory with a non-directory, drop orphaned descendants.
                    if existing.is_dir && !new_entry.is_dir {
                        let prefix = format!("{normalized}/");
                        let orphan_keys: Vec<String> = vfs
                            .range(prefix.clone()..)
                            .take_while(|(k, _)| k.starts_with(&prefix))
                            .filter(|(_, child)| child.introduced_ordinal < ordinal)
                            .map(|(k, _)| k.clone())
                            .collect();
                        for orphan_key in orphan_keys {
                            if let Some(orphan) = vfs.remove(&orphan_key)
                                && !orphan.is_dir
                                && !orphan.is_symlink
                            {
                                summary.overwritten_bytes =
                                    summary.overwritten_bytes.saturating_add(orphan.size_bytes);
                                summary.files_removed = summary.files_removed.saturating_add(1);
                            }
                        }
                    }

                    let mut updated = new_entry;
                    updated.last_change = ImageFsChangeKind::Modified;
                    summary.files_modified = summary.files_modified.saturating_add(1);
                    summary.added_bytes = summary.added_bytes.saturating_add(entry_payload_bytes);
                    diffs.push(make_diff_node(&normalized, &updated));
                    vfs.insert(normalized, updated);
                } else {
                    // Duplicate entry within the same layer: keep latest payload cleanly.
                    let mut updated = new_entry;
                    updated.last_change = existing.last_change;
                    if !existing.is_dir && !existing.is_symlink {
                        summary.added_bytes = summary
                            .added_bytes
                            .saturating_sub(existing.size_bytes)
                            .saturating_add(entry_payload_bytes);
                    } else if !updated.is_dir {
                        summary.added_bytes =
                            summary.added_bytes.saturating_add(entry_payload_bytes);
                    }
                    vfs.insert(normalized, updated);
                }
            } else {
                if vfs.len() >= MAX_VFS_ENTRIES {
                    vfs_cap_skipped_count = vfs_cap_skipped_count.saturating_add(1);
                    continue;
                }
                if !new_entry.is_dir {
                    summary.files_added = summary.files_added.saturating_add(1);
                    summary.added_bytes = summary.added_bytes.saturating_add(entry_payload_bytes);
                }
                diffs.push(make_diff_node(&normalized, &new_entry));
                vfs.insert(normalized, new_entry);
            }
        }

        // Prioritize removed/modified/larger items in per-layer diff view and bound to 250 items.
        diffs.sort_by(|a, b| {
            change_priority(a.change_in_layer)
                .cmp(&change_priority(b.change_in_layer))
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.path.cmp(&b.path))
        });
        if diffs.len() > MAX_LAYER_DIFF_ENTRIES {
            truncated_diff_layers = truncated_diff_layers.saturating_add(1);
            diffs.truncate(MAX_LAYER_DIFF_ENTRIES);
        }

        total_uncompressed_bytes =
            total_uncompressed_bytes.saturating_add(summary.uncompressed_bytes);
        total_overwritten_bytes = total_overwritten_bytes.saturating_add(summary.overwritten_bytes);
        total_whiteout_bytes = total_whiteout_bytes.saturating_add(summary.whiteout_bytes);

        layer_summaries.push(summary);
        layer_diff_entries.push(diffs);
    }

    // Compute final filesystem size and detect duplicate regular files by content SHA-256.
    let mut final_fs_bytes: u64 = 0;
    let mut by_hash: BTreeMap<&str, (u64, Vec<String>)> = BTreeMap::new();
    for (path, entry) in &vfs {
        if !entry.is_dir && !entry.is_symlink {
            final_fs_bytes = final_fs_bytes.saturating_add(entry.size_bytes);
            if entry.size_bytes > 0 && !entry.content_sha256.is_empty() {
                let bucket = by_hash
                    .entry(entry.content_sha256.as_str())
                    .or_insert_with(|| (entry.size_bytes, Vec::new()));
                bucket.0 = bucket.0.max(entry.size_bytes);
                bucket.1.push(format!("/{path}"));
            }
        }
    }

    let mut duplicate_groups: Vec<DuplicateFileGroup> = Vec::new();
    let mut duplicate_wasted_bytes: u64 = 0;
    for (sha, (file_size, mut paths)) in by_hash {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let extra_copies = (paths.len().saturating_sub(1)) as u64;
        let group_wasted = file_size.saturating_mul(extra_copies);
        duplicate_wasted_bytes = duplicate_wasted_bytes.saturating_add(group_wasted);
        duplicate_groups.push(DuplicateFileGroup {
            content_sha256: sha.to_owned(),
            file_size_bytes: file_size,
            wasted_bytes: group_wasted,
            paths,
        });
    }
    duplicate_groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| a.content_sha256.cmp(&b.content_sha256))
    });
    let truncated_duplicate_groups = duplicate_groups.len().saturating_sub(MAX_DUPLICATE_GROUPS);
    duplicate_groups.truncate(MAX_DUPLICATE_GROUPS);

    let wasted_bytes = total_overwritten_bytes
        .saturating_add(total_whiteout_bytes)
        .saturating_add(duplicate_wasted_bytes);

    let efficiency_score_pct = if total_uncompressed_bytes == 0 {
        100.0
    } else {
        ((1.0 - (wasted_bytes as f64 / total_uncompressed_bytes as f64)) * 100.0).clamp(0.0, 100.0)
    };

    let (root_tree, tree_truncated, total_tree_nodes) = build_bounded_tree(&vfs, MAX_TREE_NODES);

    let mut notices = parsed.notices.clone();
    if rejected_paths_count > 0 {
        notices.push(format!(
            "Skipped {rejected_paths_count} malformed or excessively deep tar path(s)."
        ));
    }
    if vfs_cap_skipped_count > 0 {
        notices.push(format!(
            "VFS entry cap ({MAX_VFS_ENTRIES}) reached; skipped {vfs_cap_skipped_count} additional entry(ies)."
        ));
    }
    if tree_truncated {
        notices.push(format!(
            "Filesystem tree truncated to {MAX_TREE_NODES} nodes ({total_tree_nodes} total entries)."
        ));
    }
    if truncated_diff_layers > 0 {
        notices.push(format!(
            "Per-layer diff list truncated to {MAX_LAYER_DIFF_ENTRIES} entries in {truncated_diff_layers} layer(s)."
        ));
    }
    if truncated_duplicate_groups > 0 {
        notices.push(format!(
            "Duplicate file list truncated to top {MAX_DUPLICATE_GROUPS} groups ({truncated_duplicate_groups} omitted)."
        ));
    }

    let is_running_as_root = is_root_user(&parsed.default_user);

    ImageLayerInspectionReport {
        image_ref: parsed.image_ref.clone(),
        manifest_digest: parsed.manifest_digest.clone(),
        source_label: parsed.source_label.clone(),
        os: parsed.os.clone(),
        architecture: parsed.architecture.clone(),
        default_user: parsed.default_user.clone(),
        is_running_as_root,
        env_vars_redacted: parsed.env_vars_redacted.clone(),
        exposed_ports: parsed.exposed_ports.clone(),
        entrypoint: parsed.entrypoint.clone(),
        cmd: parsed.cmd.clone(),
        total_compressed_bytes,
        total_uncompressed_bytes,
        final_fs_bytes,
        wasted_bytes,
        overwritten_bytes: total_overwritten_bytes,
        whiteout_bytes: total_whiteout_bytes,
        duplicate_wasted_bytes,
        efficiency_score_pct,
        layers: layer_summaries,
        root_tree,
        layer_diff_entries,
        duplicate_files: duplicate_groups,
        notices,
        inspected_at_epoch_ms: now_epoch_ms,
    }
}

fn is_root_user(default_user: &str) -> bool {
    let trimmed = default_user.trim();
    trimmed.is_empty() || matches!(trimmed.split(':').next(), Some("0" | "root"))
}

fn apply_removal(
    path: &str,
    removed: &VfsEntry,
    layer_idx: usize,
    summary: &mut OciLayerSummary,
    diffs: &mut Vec<ImageFsNode>,
) {
    if !removed.is_dir && !removed.is_symlink {
        summary.whiteout_bytes = summary.whiteout_bytes.saturating_add(removed.size_bytes);
        summary.files_removed = summary.files_removed.saturating_add(1);
    } else if removed.is_symlink {
        summary.files_removed = summary.files_removed.saturating_add(1);
    }
    let (_, name) = split_parent_and_name(path);
    diffs.push(ImageFsNode {
        path: format!("/{path}"),
        name: name.to_owned(),
        is_dir: removed.is_dir,
        size_bytes: removed.size_bytes,
        mode: removed.mode,
        change_in_layer: ImageFsChangeKind::Removed,
        introduced_layer_idx: layer_idx,
        link_target: removed.link_target.clone(),
        children: Vec::new(),
    });
}

fn make_diff_node(normalized_path: &str, entry: &VfsEntry) -> ImageFsNode {
    let (_, name) = split_parent_and_name(normalized_path);
    ImageFsNode {
        path: format!("/{normalized_path}"),
        name: name.to_owned(),
        is_dir: entry.is_dir,
        size_bytes: entry.size_bytes,
        mode: entry.mode,
        change_in_layer: entry.last_change,
        introduced_layer_idx: entry.introduced_layer_idx,
        link_target: entry.link_target.clone(),
        children: Vec::new(),
    }
}

fn change_priority(kind: ImageFsChangeKind) -> u8 {
    match kind {
        ImageFsChangeKind::Removed => 0,
        ImageFsChangeKind::Modified => 1,
        ImageFsChangeKind::Added => 2,
        ImageFsChangeKind::Unchanged => 3,
    }
}

/// Normalizes a POSIX tar entry path to a relative slash-separated form without leading/trailing `/`.
///
/// Returns `Some("")` for root markers (e.g. `""`, `"."`, `"./"`, `"/"`), and `None` for invalid
/// paths containing NUL bytes, `..` traversal segments, or depth exceeding [`MAX_PATH_DEPTH`].
fn normalize_oci_path(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b == 0) {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        parts.push(segment);
        if parts.len() > MAX_PATH_DEPTH {
            return None;
        }
    }
    Some(parts.join("/"))
}

fn split_parent_and_name(normalized_path: &str) -> (&str, &str) {
    match normalized_path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", normalized_path),
    }
}

fn ensure_parent_dirs(
    normalized_path: &str,
    layer_idx: usize,
    ordinal: usize,
    vfs: &mut BTreeMap<String, VfsEntry>,
    vfs_cap_skipped_count: &mut usize,
) {
    let mut search_from = 0;
    while let Some(rel_slash) = normalized_path[search_from..].find('/') {
        let slash_idx = search_from + rel_slash;
        let parent = &normalized_path[..slash_idx];
        if !parent.is_empty() && !vfs.contains_key(parent) {
            if vfs.len() >= MAX_VFS_ENTRIES {
                *vfs_cap_skipped_count = vfs_cap_skipped_count.saturating_add(1);
                return;
            }
            vfs.insert(
                parent.to_owned(),
                VfsEntry {
                    size_bytes: 0,
                    mode: 0o755,
                    is_dir: true,
                    is_symlink: false,
                    link_target: None,
                    content_sha256: String::new(),
                    introduced_layer_idx: layer_idx,
                    introduced_ordinal: ordinal,
                    last_change: ImageFsChangeKind::Added,
                },
            );
        }
        search_from = slash_idx + 1;
    }
}

/// Builds a hierarchical directory tree sorted dirs-first then descending size, bounded to
/// `max_nodes` using breadth-first admission so top-level entries remain visible.
fn build_bounded_tree(
    vfs: &BTreeMap<String, VfsEntry>,
    max_nodes: usize,
) -> (Vec<ImageFsNode>, bool, usize) {
    let total_entries = vfs.len();
    if total_entries == 0 || max_nodes == 0 {
        return (Vec::new(), total_entries > 0, total_entries);
    }

    let mut builders: BTreeMap<String, TreeNodeBuilder> = BTreeMap::new();
    let mut root_keys: Vec<String> = Vec::new();

    for (path, entry) in vfs {
        let (parent, name) = split_parent_and_name(path);
        builders.insert(
            path.clone(),
            TreeNodeBuilder {
                path: format!("/{path}"),
                name: name.to_owned(),
                is_dir: entry.is_dir,
                size_bytes: if entry.is_dir { 0 } else { entry.size_bytes },
                mode: entry.mode,
                change_in_layer: entry.last_change,
                introduced_layer_idx: entry.introduced_layer_idx,
                link_target: entry.link_target.clone(),
                children: Vec::new(),
            },
        );
        if parent.is_empty() {
            root_keys.push(path.clone());
        } else if let Some(parent_node) = builders.get_mut(parent) {
            parent_node.children.push(path.clone());
        } else {
            root_keys.push(path.clone());
        }
    }

    // Roll up directory sizes bottom-up (longest/deepest paths first).
    let mut paths_by_depth_desc: Vec<String> = builders.keys().cloned().collect();
    paths_by_depth_desc.sort_by(|a, b| {
        let da = a.bytes().filter(|&ch| ch == b'/').count();
        let db = b.bytes().filter(|&ch| ch == b'/').count();
        db.cmp(&da).then_with(|| a.cmp(b))
    });
    for path in &paths_by_depth_desc {
        let (parent, _) = split_parent_and_name(path);
        if parent.is_empty() {
            continue;
        }
        let child_size = builders.get(path).map_or(0, |n| n.size_bytes);
        if let Some(parent_node) = builders.get_mut(parent) {
            parent_node.size_bytes = parent_node.size_bytes.saturating_add(child_size);
        }
    }

    // Sort root keys and every directory's children: dirs first, descending size, ascending name.
    let sort_keys = |keys: &mut Vec<String>, map: &BTreeMap<String, TreeNodeBuilder>| {
        keys.sort_by(|a, b| {
            let na = map.get(a);
            let nb = map.get(b);
            match (na, nb) {
                (Some(la), Some(lb)) => lb
                    .is_dir
                    .cmp(&la.is_dir)
                    .then_with(|| lb.size_bytes.cmp(&la.size_bytes))
                    .then_with(|| la.name.cmp(&lb.name)),
                _ => a.cmp(b),
            }
        });
    };

    sort_keys(&mut root_keys, &builders);
    let all_keys: Vec<String> = builders.keys().cloned().collect();
    for key in all_keys {
        let mut children = builders
            .get(&key)
            .map(|n| n.children.clone())
            .unwrap_or_default();
        if !children.is_empty() {
            sort_keys(&mut children, &builders);
            if let Some(node) = builders.get_mut(&key) {
                node.children = children;
            }
        }
    }

    // BFS selection of nodes that fit within `max_nodes` so top-level dirs always render.
    let mut allowed: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for rk in &root_keys {
        if allowed.len() >= max_nodes {
            break;
        }
        allowed.insert(rk.clone());
        queue.push_back(rk.clone());
    }
    while let Some(key) = queue.pop_front() {
        if allowed.len() >= max_nodes {
            break;
        }
        if let Some(node) = builders.get(&key) {
            for child in &node.children {
                if allowed.len() >= max_nodes {
                    break;
                }
                if allowed.insert(child.clone()) {
                    queue.push_back(child.clone());
                }
            }
        }
    }

    let truncated = total_entries > allowed.len();
    let tree: Vec<ImageFsNode> = root_keys
        .into_iter()
        .filter(|k| allowed.contains(k))
        .filter_map(|k| materialize_node(&k, &builders, &allowed, 0))
        .collect();

    (tree, truncated, total_entries)
}

fn materialize_node(
    key: &str,
    builders: &BTreeMap<String, TreeNodeBuilder>,
    allowed: &BTreeSet<String>,
    depth: usize,
) -> Option<ImageFsNode> {
    if depth > MAX_PATH_DEPTH + 1 {
        return None;
    }
    let builder = builders.get(key)?;
    let children = builder
        .children
        .iter()
        .filter(|child| allowed.contains(*child))
        .filter_map(|child| materialize_node(child, builders, allowed, depth + 1))
        .collect();

    Some(ImageFsNode {
        path: builder.path.clone(),
        name: builder.name.clone(),
        is_dir: builder.is_dir,
        size_bytes: builder.size_bytes,
        mode: builder.mode,
        change_in_layer: builder.change_in_layer,
        introduced_layer_idx: builder.introduced_layer_idx,
        link_target: builder.link_target.clone(),
        children,
    })
}
