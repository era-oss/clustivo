//! Pure in-memory Cloud Billing CSV importer, cost reconciliation engine,
//! and OWASP formula-injection-neutralized RFC 4180 CSV exporter (`P2-2`).
//!
//! Zero `tokio`, zero `std::fs`, zero `std::net`, zero panics (`unwrap`/`expect`/`todo!`).
//! Operates strictly on caller-supplied `&[u8]` byte slices using [`csv`].

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    AppError, BillingCapacityType, BillingEffectiveRate, BillingImportSummary,
    BillingNamespaceReconciliationRow, BillingOrphanSpendEntry, BillingProviderKind,
    BillingReconciliationReport, ClusterSnapshot, CostAttributionSource, LocalPricingConfig,
};
use serde_json::Value;

use crate::capacity::compute_namespace_capacity;
use crate::helpers::{days_from_civil, parse_rfc3339_epoch_ms, resources_of_kind};
use crate::node_topology::extract_node_allocatable;

/// Maximum accepted billing CSV payload size in bytes (`32 MiB`).
pub const MAX_BILLING_CSV_BYTES: usize = 32 * 1024 * 1024;
/// Maximum accepted billing CSV data rows (excluding header row).
pub const MAX_BILLING_CSV_ROWS: usize = 500_000;
/// Maximum serialized byte size allowed for a single CSV row.
pub const MAX_CSV_RECORD_BYTES: usize = 64 * 1024;
/// Maximum rows retained per output collection to keep UI rendering bounded.
pub const MAX_BILLING_RECONCILIATION_ROWS: usize = 5_000;

const MAX_WARNINGS: usize = 50;
const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const DEFAULT_HOURS_PER_MONTH: f64 = 730.0;
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Detects the cloud billing CSV provider schema from normalized header names.
#[must_use]
pub fn detect_billing_provider(headers: &[String]) -> BillingProviderKind {
    let norm: Vec<String> = headers.iter().map(|h| normalize_header(h)).collect();
    let has = |needle: &str| norm.iter().any(|h| h == needle);
    let has_prefix = |prefix: &str| norm.iter().any(|h| h.starts_with(prefix));

    // AWS CUR 1.0 (slash-delimited) and CUR 2.0 (snake_case).
    let aws_score = [
        has("lineitem/unblendedcost"),
        has("lineitem/netunblendedcost"),
        has("lineitem/blendedcost"),
        has("line_item_unblended_cost"),
        has("line_item_net_unblended_cost"),
        has("line_item_blended_cost"),
        has("lineitem/usagetype"),
        has("line_item_usage_type"),
        has("lineitem/resourceid"),
        has("line_item_resource_id"),
        has("product/instancetype"),
        has("product_instance_type"),
        has("pricing/term"),
        has("pricing_term"),
        has_prefix("resourcetags/"),
        has_prefix("resource_tags_"),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();

    if aws_score >= 2
        || has("lineitem/unblendedcost")
        || has("lineitem/netunblendedcost")
        || has("line_item_unblended_cost")
        || has("line_item_net_unblended_cost")
    {
        return BillingProviderKind::AwsCur;
    }

    // Azure Cost Management exports.
    let azure_score = [
        has("costinbillingcurrency"),
        has("costinusd"),
        has("pretaxcost"),
        has("metercategory"),
        has("metername"),
        has("metersubcategory"),
        has("resourcelocation"),
        has("pricingmodel"),
        has("billingcurrency"),
        has("billingcurrencycode"),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();

    if azure_score >= 2 || has("costinbillingcurrency") || has("pretaxcost") {
        return BillingProviderKind::AzureCost;
    }

    // GCP Billing Export.
    let gcp_score = [
        has("service.description"),
        has("sku.description"),
        has("credits"),
        has("labels"),
        has("usage_start_time"),
        has("usage_end_time"),
        has("project.id"),
        has("location.region"),
        has("usage.amount"),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();

    if gcp_score >= 2
        || has("sku.description")
        || has("service.description")
        || (has("cost") && has("credits"))
    {
        return BillingProviderKind::GcpBilling;
    }

    BillingProviderKind::Generic
}

/// Parses a local cloud billing CSV byte slice in-memory and reconciles it against
/// an optional [`ClusterSnapshot`] and [`LocalPricingConfig`].
pub fn parse_and_reconcile_billing_csv(
    csv_bytes: &[u8],
    provider_hint: BillingProviderKind,
    source_filename: &str,
    label: Option<&str>,
    snapshot: Option<&ClusterSnapshot>,
    pricing: &LocalPricingConfig,
    now_epoch_ms: i64,
) -> Result<BillingReconciliationReport, AppError> {
    if csv_bytes.len() > MAX_BILLING_CSV_BYTES {
        return Err(AppError::validation(format!(
            "billing CSV exceeds maximum allowed size of {MAX_BILLING_CSV_BYTES} bytes (got {} bytes)",
            csv_bytes.len()
        )));
    }

    let trimmed_bytes = strip_utf8_bom(csv_bytes);
    if trimmed_bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(AppError::validation("billing CSV payload is empty"));
    }

    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(trimmed_bytes);

    let header_record = reader
        .headers()
        .map_err(|err| AppError::validation(format!("failed to read billing CSV header: {err}")))?
        .clone();

    let raw_headers: Vec<String> = header_record.iter().map(str::to_owned).collect();
    if raw_headers.is_empty() || raw_headers.iter().all(|h| h.trim().is_empty()) {
        return Err(AppError::validation(
            "billing CSV header row is missing or empty",
        ));
    }

    let norm_headers: Vec<String> = raw_headers.iter().map(|h| normalize_header(h)).collect();
    let provider = match provider_hint {
        BillingProviderKind::AutoDetect => detect_billing_provider(&raw_headers),
        explicit => explicit,
    };
    let cols = ColumnIndex::build(&norm_headers, provider);

    if cols.cost_cols.is_empty() {
        return Err(AppError::validation(format!(
            "billing CSV ({}) does not contain a recognized cost column",
            provider_label(provider)
        )));
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut record = csv::StringRecord::new();
    let mut row_num: usize = 0;
    let mut parsed_rows: u64 = 0;
    let mut skipped_rows: u64 = 0;
    let mut total_billed_usd: f64 = 0.0;
    let mut currency: Option<String> = None;
    let mut period_start: Option<String> = None;
    let mut period_end: Option<String> = None;
    let mut min_start_ms: Option<i64> = None;
    let mut max_end_ms: Option<i64> = None;
    let mut flex_warning_count: u64 = 0;

    let mut rate_acc: BTreeMap<RateKey, RateAccum> = BTreeMap::new();
    let mut ns_acc: BTreeMap<NamespaceKey, NamespaceAccum> = BTreeMap::new();
    let mut untagged_acc: BTreeMap<OrphanKey, OrphanAccum> = BTreeMap::new();
    let mut unknown_cluster_acc: BTreeMap<OrphanKey, OrphanAccum> = BTreeMap::new();

    let expected_cols = raw_headers.len();

    loop {
        let has_row = match reader.read_record(&mut record) {
            Ok(b) => b,
            Err(err) => {
                row_num = row_num.saturating_add(1);
                if row_num > MAX_BILLING_CSV_ROWS {
                    return Err(AppError::validation(format!(
                        "billing CSV exceeds maximum row limit of {MAX_BILLING_CSV_ROWS}"
                    )));
                }
                skipped_rows = skipped_rows.saturating_add(1);
                push_warning(
                    &mut warnings,
                    format!("row {row_num}: malformed CSV record skipped ({err})"),
                );
                continue;
            }
        };
        if !has_row {
            break;
        }

        row_num = row_num.saturating_add(1);
        if row_num > MAX_BILLING_CSV_ROWS {
            return Err(AppError::validation(format!(
                "billing CSV exceeds maximum row limit of {MAX_BILLING_CSV_ROWS}"
            )));
        }

        let record_bytes: usize = record.as_slice().len();
        if record_bytes > MAX_CSV_RECORD_BYTES {
            skipped_rows = skipped_rows.saturating_add(1);
            push_warning(
                &mut warnings,
                format!(
                    "row {row_num}: exceeded per-row limit ({record_bytes} > {MAX_CSV_RECORD_BYTES} bytes)"
                ),
            );
            continue;
        }

        if record.iter().all(|f| f.trim().is_empty()) {
            continue;
        }

        if record.len() != expected_cols {
            flex_warning_count = flex_warning_count.saturating_add(1);
            if flex_warning_count <= 5 {
                push_warning(
                    &mut warnings,
                    format!(
                        "row {row_num}: expected {expected_cols} columns, found {} (flexible parsing applied)",
                        record.len()
                    ),
                );
            }
        }

        let billed_usd = match extract_net_cost(&record, &cols, provider) {
            Ok(cost) => cost,
            Err(reason) => {
                skipped_rows = skipped_rows.saturating_add(1);
                push_warning(&mut warnings, format!("row {row_num}: {reason}"));
                continue;
            }
        };

        let list_cost_usd = extract_first_finite_number(&record, &cols.list_cost_cols);
        let usage_hours = extract_usage_hours(&record, &cols);

        if currency.is_none()
            && let Some(cur) = first_non_empty(&record, &cols.currency_cols)
        {
            currency = Some(cur.to_ascii_uppercase());
        }

        if let Some(start) = first_non_empty(&record, &cols.period_start_cols) {
            if let Some(ms) = parse_billing_timestamp_ms(start) {
                if min_start_ms.is_none_or(|cur| ms < cur) {
                    min_start_ms = Some(ms);
                    period_start = Some(start.to_owned());
                }
            } else if period_start.as_deref().is_none_or(|cur| start < cur) {
                period_start = Some(start.to_owned());
            }
        }
        if let Some(end) = first_non_empty(&record, &cols.period_end_cols) {
            if let Some(ms) = parse_billing_timestamp_ms(end) {
                if max_end_ms.is_none_or(|cur| ms > cur) {
                    max_end_ms = Some(ms);
                    period_end = Some(end.to_owned());
                }
            } else if period_end.as_deref().is_none_or(|cur| end > cur) {
                period_end = Some(end.to_owned());
            }
        }

        let region = first_non_empty(&record, &cols.region_cols)
            .unwrap_or("unknown")
            .to_owned();
        let raw_usage_type = first_non_empty(&record, &cols.usage_type_cols).unwrap_or("");
        let raw_service = first_non_empty(&record, &cols.service_cols);
        let raw_sku = first_non_empty(&record, &cols.sku_cols);
        let raw_resource = first_non_empty(&record, &cols.resource_cols);
        let instance_type = extract_instance_type(&record, &cols, raw_usage_type, raw_sku);
        let service_or_sku = compose_service_or_sku(raw_service, raw_sku, raw_resource);

        let (tag_cluster, tag_namespace, tag_capacity) =
            extract_k8s_tags(&record, &norm_headers, &cols);
        let capacity_type = detect_capacity_type(
            &record,
            &cols,
            raw_usage_type,
            raw_sku.unwrap_or(""),
            tag_capacity.as_deref(),
        );

        parsed_rows = parsed_rows.saturating_add(1);
        total_billed_usd += billed_usd;

        // Track effective rate per (region, instance_type, capacity_type).
        if let Some(ref inst) = instance_type
            && usage_hours > 0.0
        {
            let rk = RateKey {
                region: region.clone(),
                instance_type: inst.clone(),
                capacity_type: CapacityKey(capacity_type),
            };
            let acc = rate_acc.entry(rk).or_default();
            acc.total_billed_usd += billed_usd;
            acc.total_usage_hours += usage_hours;
            if let Some(lc) = list_cost_usd
                && lc >= 0.0
            {
                acc.total_list_usd += lc;
                acc.has_list_cost = true;
            }
            acc.row_count = acc.row_count.saturating_add(1);
        }

        // Attribute to cluster/namespace or orphan bucket.
        match (tag_cluster, tag_namespace) {
            (Some(c), Some(ns)) => {
                if let Some(snap) = snapshot
                    && !cluster_tag_matches(&c, snap)
                {
                    let ok = OrphanKey {
                        reason: "unknown_cluster".to_owned(),
                        service_or_sku,
                        region,
                        instance_type,
                    };
                    let acc = unknown_cluster_acc.entry(ok).or_default();
                    acc.billed_usd += billed_usd;
                    acc.row_count = acc.row_count.saturating_add(1);
                } else {
                    let nk = NamespaceKey {
                        cluster_match: Some(c),
                        namespace: ns,
                    };
                    let acc = ns_acc.entry(nk).or_default();
                    acc.billed_usd += billed_usd;
                    acc.row_count = acc.row_count.saturating_add(1);
                    if acc.sample_service.is_empty() {
                        acc.sample_service = service_or_sku;
                        acc.sample_region = region;
                        acc.sample_instance_type = instance_type;
                    }
                }
            }
            (None, Some(ns)) => {
                let nk = NamespaceKey {
                    cluster_match: None,
                    namespace: ns,
                };
                let acc = ns_acc.entry(nk).or_default();
                acc.billed_usd += billed_usd;
                acc.row_count = acc.row_count.saturating_add(1);
                if acc.sample_service.is_empty() {
                    acc.sample_service = service_or_sku;
                    acc.sample_region = region;
                    acc.sample_instance_type = instance_type;
                }
            }
            (Some(c), None) => {
                let reason = if let Some(snap) = snapshot
                    && !cluster_tag_matches(&c, snap)
                {
                    "unknown_cluster"
                } else {
                    "untagged"
                };
                let ok = OrphanKey {
                    reason: reason.to_owned(),
                    service_or_sku,
                    region,
                    instance_type,
                };
                let target = if reason == "unknown_cluster" {
                    &mut unknown_cluster_acc
                } else {
                    &mut untagged_acc
                };
                let acc = target.entry(ok).or_default();
                acc.billed_usd += billed_usd;
                acc.row_count = acc.row_count.saturating_add(1);
            }
            (None, None) => {
                let ok = OrphanKey {
                    reason: "untagged".to_owned(),
                    service_or_sku,
                    region,
                    instance_type,
                };
                let acc = untagged_acc.entry(ok).or_default();
                acc.billed_usd += billed_usd;
                acc.row_count = acc.row_count.saturating_add(1);
            }
        }
    }

    if flex_warning_count > 5 {
        push_warning(
            &mut warnings,
            format!(
                "{} additional rows had mismatched column counts (flexible parsing applied)",
                flex_warning_count - 5
            ),
        );
    }

    let period_hours = compute_period_hours(min_start_ms, max_end_ms, pricing);
    let effective_rates = build_effective_rates(provider, rate_acc);

    let (namespace_rows, unknown_ns_orphans, tagged_billed_usd, untagged_or_orphan_usd) =
        reconcile_namespaces_and_orphans(
            ns_acc,
            untagged_acc,
            unknown_cluster_acc,
            snapshot,
            pricing,
            period_hours,
            total_billed_usd,
        );

    let calibrated_pricing =
        snapshot.and_then(|snap| derive_calibrated_pricing(snap, &effective_rates, pricing));

    let effective_label = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(source_filename)
        .to_owned();

    let import_id = compute_deterministic_import_id(
        provider,
        source_filename,
        now_epoch_ms,
        csv_bytes,
        parsed_rows,
    );

    let summary = BillingImportSummary {
        import_id,
        label: effective_label,
        provider,
        source_filename: source_filename.to_owned(),
        currency: currency.unwrap_or_else(|| "USD".to_owned()),
        period_start,
        period_end,
        total_rows_parsed: parsed_rows,
        skipped_rows,
        total_billed_usd: round_usd(total_billed_usd),
        tagged_billed_usd: round_usd(tagged_billed_usd),
        untagged_or_orphan_usd: round_usd(untagged_or_orphan_usd),
        imported_at_epoch_ms: now_epoch_ms,
    };

    Ok(BillingReconciliationReport {
        summary,
        cluster_id: snapshot.map(|s| s.cluster_id.clone()),
        effective_rates,
        namespace_rows,
        orphan_spend: unknown_ns_orphans,
        calibrated_pricing,
        warnings,
    })
}

/// Re-reconciles an existing [`BillingReconciliationReport`] against an updated [`ClusterSnapshot`]
/// and [`LocalPricingConfig`] without needing to re-read the original CSV file.
#[must_use]
pub fn reconcile_billing_report_with_snapshot(
    report: &BillingReconciliationReport,
    snapshot: Option<&ClusterSnapshot>,
    pricing: &LocalPricingConfig,
) -> BillingReconciliationReport {
    let min_start_ms = report
        .summary
        .period_start
        .as_deref()
        .and_then(parse_billing_timestamp_ms);
    let max_end_ms = report
        .summary
        .period_end
        .as_deref()
        .and_then(parse_billing_timestamp_ms);
    let period_hours = compute_period_hours(min_start_ms, max_end_ms, pricing);

    let mut ns_acc: BTreeMap<NamespaceKey, NamespaceAccum> = BTreeMap::new();
    for row in &report.namespace_rows {
        if row.row_count == 0 {
            // Drop synthetic estimate-only rows carried over from the previous snapshot.
            continue;
        }
        let key = NamespaceKey {
            cluster_match: row.cluster_match.clone(),
            namespace: row.namespace.clone(),
        };
        let acc = ns_acc.entry(key).or_default();
        acc.billed_usd += row.billed_usd;
        acc.row_count = acc.row_count.saturating_add(row.row_count);
    }

    let mut untagged_acc: BTreeMap<OrphanKey, OrphanAccum> = BTreeMap::new();
    let mut unknown_cluster_acc: BTreeMap<OrphanKey, OrphanAccum> = BTreeMap::new();
    for orphan in &report.orphan_spend {
        if orphan.reason == "unknown_namespace" {
            // Rebuilt cleanly from `ns_acc` against the new snapshot.
            continue;
        }
        let ok = OrphanKey {
            reason: orphan.reason.clone(),
            service_or_sku: orphan.service_or_sku.clone(),
            region: orphan.region.clone(),
            instance_type: orphan.instance_type.clone(),
        };
        let target = if orphan.reason == "unknown_cluster" {
            &mut unknown_cluster_acc
        } else {
            &mut untagged_acc
        };
        let acc = target.entry(ok).or_default();
        acc.billed_usd += orphan.billed_usd;
        acc.row_count = acc.row_count.saturating_add(orphan.row_count);
    }

    let (namespace_rows, orphan_spend, tagged_billed_usd, untagged_or_orphan_usd) =
        reconcile_namespaces_and_orphans(
            ns_acc,
            untagged_acc,
            unknown_cluster_acc,
            snapshot,
            pricing,
            period_hours,
            report.summary.total_billed_usd,
        );

    let calibrated_pricing =
        snapshot.and_then(|snap| derive_calibrated_pricing(snap, &report.effective_rates, pricing));

    let mut summary = report.summary.clone();
    summary.tagged_billed_usd = round_usd(tagged_billed_usd);
    summary.untagged_or_orphan_usd = round_usd(untagged_or_orphan_usd);

    BillingReconciliationReport {
        summary,
        cluster_id: snapshot.map(|s| s.cluster_id.clone()),
        effective_rates: report.effective_rates.clone(),
        namespace_rows,
        orphan_spend,
        calibrated_pricing,
        warnings: report.warnings.clone(),
    }
}

/// Neutralizes spreadsheet formula injection (OWASP CSV injection defense).
///
/// Strips NUL bytes and prefixes leading `=`, `+`, `-`, `@`, `\t`, or `\r`
/// (including after leading ASCII whitespace) with a single quote `'`.
#[must_use]
pub fn neutralize_csv_formula_cell(raw: &str) -> String {
    let cleaned = if raw.contains('\0') {
        raw.replace('\0', "")
    } else {
        raw.to_owned()
    };

    let first_is_formula = cleaned
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n'));
    let trimmed_is_formula = cleaned
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n'));

    if first_is_formula || trimmed_is_formula {
        format!("'{cleaned}")
    } else {
        cleaned
    }
}

/// Renders a [`BillingReconciliationReport`] to RFC 4180 CSV with OWASP
/// formula-injection neutralization applied to every text cell.
pub fn render_billing_reconciliation_csv(
    report: &BillingReconciliationReport,
) -> Result<String, AppError> {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    let currency = neutralize_csv_formula_cell(&report.summary.currency);
    let provider = neutralize_csv_formula_cell(provider_label(report.summary.provider));

    let write_err = |err: csv::Error| {
        AppError::internal(format!(
            "failed to render billing reconciliation CSV: {err}"
        ))
    };

    writer
        .write_record([
            "record_type",
            "provider",
            "cluster",
            "namespace",
            "region",
            "instance_type",
            "capacity_type",
            "service_or_sku",
            "attribution_source",
            "matched_in_cluster",
            "billed_usd",
            "estimated_usd",
            "variance_usd",
            "variance_pct",
            "effective_hourly_usd",
            "list_hourly_usd",
            "effective_discount_pct",
            "usage_hours",
            "pct_of_total",
            "row_count",
            "currency",
            "reason",
        ])
        .map_err(write_err)?;

    for row in &report.namespace_rows {
        let cluster = neutralize_csv_formula_cell(row.cluster_match.as_deref().unwrap_or(""));
        let ns = neutralize_csv_formula_cell(&row.namespace);
        let source = neutralize_csv_formula_cell(attribution_label(row.attribution_source));
        let variance_pct = row
            .variance_pct
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default();

        writer
            .write_record([
                "namespace_reconciliation",
                provider.as_str(),
                cluster.as_str(),
                ns.as_str(),
                "",
                "",
                "",
                "",
                source.as_str(),
                if row.matched_in_cluster {
                    "true"
                } else {
                    "false"
                },
                &format!("{:.4}", row.billed_usd),
                &format!("{:.4}", row.estimated_usd),
                &format!("{:.4}", row.variance_usd),
                &variance_pct,
                "",
                "",
                "",
                "",
                "",
                &row.row_count.to_string(),
                currency.as_str(),
                "",
            ])
            .map_err(write_err)?;
    }

    for rate in &report.effective_rates {
        let r_provider = neutralize_csv_formula_cell(provider_label(rate.provider));
        let region = neutralize_csv_formula_cell(&rate.region);
        let inst = neutralize_csv_formula_cell(&rate.instance_type);
        let cap = neutralize_csv_formula_cell(capacity_label(rate.capacity_type));
        let list_hourly = rate
            .list_hourly_usd
            .map(|v| format!("{v:.6}"))
            .unwrap_or_default();
        let discount = rate
            .effective_discount_pct
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default();

        writer
            .write_record([
                "effective_rate",
                r_provider.as_str(),
                "",
                "",
                region.as_str(),
                inst.as_str(),
                cap.as_str(),
                "",
                "",
                "",
                &format!("{:.4}", rate.total_billed_usd),
                "",
                "",
                "",
                &format!("{:.6}", rate.effective_hourly_usd),
                &list_hourly,
                &discount,
                &format!("{:.4}", rate.total_usage_hours),
                "",
                &rate.row_count.to_string(),
                currency.as_str(),
                "",
            ])
            .map_err(write_err)?;
    }

    for orphan in &report.orphan_spend {
        let region = neutralize_csv_formula_cell(&orphan.region);
        let inst = neutralize_csv_formula_cell(orphan.instance_type.as_deref().unwrap_or(""));
        let service = neutralize_csv_formula_cell(&orphan.service_or_sku);
        let reason = neutralize_csv_formula_cell(&orphan.reason);

        writer
            .write_record([
                "orphan_spend",
                provider.as_str(),
                "",
                "",
                region.as_str(),
                inst.as_str(),
                "",
                service.as_str(),
                "",
                "false",
                &format!("{:.4}", orphan.billed_usd),
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                &format!("{:.2}", orphan.pct_of_total),
                &orphan.row_count.to_string(),
                currency.as_str(),
                reason.as_str(),
            ])
            .map_err(write_err)?;
    }

    let bytes = writer
        .into_inner()
        .map_err(|err| AppError::internal(format!("failed to finalize CSV buffer: {err}")))?;
    String::from_utf8(bytes)
        .map_err(|err| AppError::internal(format!("rendered billing CSV was not UTF-8: {err}")))
}

#[derive(Default)]
struct ColumnIndex {
    cost_cols: Vec<usize>,
    credits_cols: Vec<usize>,
    list_cost_cols: Vec<usize>,
    usage_amount_cols: Vec<usize>,
    usage_unit_cols: Vec<usize>,
    currency_cols: Vec<usize>,
    period_start_cols: Vec<usize>,
    period_end_cols: Vec<usize>,
    region_cols: Vec<usize>,
    instance_type_cols: Vec<usize>,
    usage_type_cols: Vec<usize>,
    service_cols: Vec<usize>,
    sku_cols: Vec<usize>,
    resource_cols: Vec<usize>,
    capacity_cols: Vec<usize>,
    line_item_type_cols: Vec<usize>,
    ns_tag_cols: Vec<usize>,
    cluster_tag_cols: Vec<usize>,
    capacity_tag_cols: Vec<usize>,
    json_tag_cols: Vec<usize>,
}

impl ColumnIndex {
    fn build(norm_headers: &[String], provider: BillingProviderKind) -> Self {
        let find_all = |candidates: &[&str]| -> Vec<usize> {
            let mut out = Vec::new();
            for cand in candidates {
                if let Some(pos) = norm_headers.iter().position(|h| h == cand) {
                    out.push(pos);
                }
            }
            out
        };

        let cost_cols = match provider {
            BillingProviderKind::AwsCur => find_all(&[
                "lineitem/netunblendedcost",
                "line_item_net_unblended_cost",
                "lineitem/unblendedcost",
                "line_item_unblended_cost",
                "lineitem/blendedcost",
                "line_item_blended_cost",
                "cost_usd",
                "cost",
            ]),
            BillingProviderKind::GcpBilling => find_all(&["cost", "cost_usd", "net_cost"]),
            BillingProviderKind::AzureCost => find_all(&[
                "costinbillingcurrency",
                "costinusd",
                "cost",
                "pretaxcost",
                "cost_usd",
            ]),
            BillingProviderKind::Generic | BillingProviderKind::AutoDetect => {
                find_all(&["cost_usd", "billed_usd", "cost", "amount"])
            }
        };

        let credits_cols = find_all(&["credits", "credit_amount"]);
        let list_cost_cols = find_all(&[
            "pricing/publicondemandcost",
            "pricing_public_on_demand_cost",
            "list_cost_usd",
            "list_cost",
            "paygcost",
        ]);
        let usage_amount_cols = find_all(&[
            "lineitem/usageamount",
            "line_item_usage_amount",
            "usage.amount",
            "usage_amount",
            "quantity",
            "usagequantity",
            "usage_hours",
            "hours",
        ]);
        let usage_unit_cols = find_all(&[
            "pricing/unit",
            "pricing_unit",
            "usage.unit",
            "usage_unit",
            "unitofmeasure",
            "unit",
        ]);
        let currency_cols = find_all(&[
            "lineitem/currencycode",
            "line_item_currency_code",
            "billingcurrencycode",
            "billingcurrency",
            "currency",
        ]);
        let period_start_cols = find_all(&[
            "lineitem/usagestartdate",
            "line_item_usage_start_date",
            "usage_start_time",
            "billingperiodstartdate",
            "date",
            "period_start",
        ]);
        let period_end_cols = find_all(&[
            "lineitem/usageenddate",
            "line_item_usage_end_date",
            "usage_end_time",
            "billingperiodenddate",
            "period_end",
        ]);
        let region_cols = find_all(&[
            "product/region",
            "product_region",
            "product/regioncode",
            "product_region_code",
            "location.region",
            "location.location",
            "resourcelocation",
            "location",
            "region",
        ]);
        let instance_type_cols = find_all(&[
            "product/instancetype",
            "product_instance_type",
            "instance_type",
            "instancetype",
        ]);
        let usage_type_cols =
            find_all(&["lineitem/usagetype", "line_item_usage_type", "usagetype"]);
        let service_cols = find_all(&[
            "product/servicecode",
            "product_servicecode",
            "product/productname",
            "product_product_name",
            "service.description",
            "service_description",
            "metercategory",
            "service",
            "resource",
        ]);
        let sku_cols = find_all(&[
            "sku.description",
            "sku_description",
            "metername",
            "metersubcategory",
            "lineitem/usagetype",
            "line_item_usage_type",
            "sku",
            "resource",
        ]);
        let resource_cols = find_all(&[
            "lineitem/resourceid",
            "line_item_resource_id",
            "resourceid",
            "resource.name",
            "resource",
        ]);
        let capacity_cols = find_all(&[
            "pricing/term",
            "pricing_term",
            "pricingmodel",
            "pricing_model",
            "capacity_type",
            "capacitytype",
            "chargetype",
            "benefittype",
            "tier",
        ]);
        let line_item_type_cols = find_all(&[
            "lineitem/lineitemtype",
            "line_item_line_item_type",
            "chargetype",
        ]);

        let mut ns_tag_cols = Vec::new();
        let mut cluster_tag_cols = Vec::new();
        let mut capacity_tag_cols = Vec::new();
        let mut json_tag_cols = Vec::new();

        for (idx, h) in norm_headers.iter().enumerate() {
            if matches!(
                h.as_str(),
                "resource_tags" | "resourcetags" | "labels" | "tags" | "additionalinfo"
            ) {
                json_tag_cols.push(idx);
                continue;
            }
            if is_flat_namespace_col(h) {
                ns_tag_cols.push(idx);
            } else if is_flat_cluster_col(h) {
                cluster_tag_cols.push(idx);
            } else if is_flat_capacity_tag_col(h) {
                capacity_tag_cols.push(idx);
            }
        }

        Self {
            cost_cols,
            credits_cols,
            list_cost_cols,
            usage_amount_cols,
            usage_unit_cols,
            currency_cols,
            period_start_cols,
            period_end_cols,
            region_cols,
            instance_type_cols,
            usage_type_cols,
            service_cols,
            sku_cols,
            resource_cols,
            capacity_cols,
            line_item_type_cols,
            ns_tag_cols,
            cluster_tag_cols,
            capacity_tag_cols,
            json_tag_cols,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CapacityKey(BillingCapacityType);

impl CapacityKey {
    fn rank(self) -> u8 {
        match self.0 {
            BillingCapacityType::OnDemand => 0,
            BillingCapacityType::Spot => 1,
            BillingCapacityType::ReservedOrSavingsPlan => 2,
            BillingCapacityType::Unknown => 3,
        }
    }
}

impl Ord for CapacityKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for CapacityKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RateKey {
    region: String,
    instance_type: String,
    capacity_type: CapacityKey,
}

#[derive(Default)]
struct RateAccum {
    total_billed_usd: f64,
    total_usage_hours: f64,
    total_list_usd: f64,
    has_list_cost: bool,
    row_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NamespaceKey {
    cluster_match: Option<String>,
    namespace: String,
}

#[derive(Default)]
struct NamespaceAccum {
    billed_usd: f64,
    row_count: u64,
    sample_service: String,
    sample_region: String,
    sample_instance_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OrphanKey {
    reason: String,
    service_or_sku: String,
    region: String,
    instance_type: Option<String>,
}

#[derive(Default)]
struct OrphanAccum {
    billed_usd: f64,
    row_count: u64,
}

fn normalize_header(raw: &str) -> String {
    raw.trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase()
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&UTF8_BOM).unwrap_or(bytes)
}

fn is_flat_namespace_col(h: &str) -> bool {
    if matches!(h, "namespace" | "k8s_namespace" | "k8s-namespace") {
        return true;
    }
    if let Some(suffix) = strip_tag_prefix(h) {
        return is_namespace_tag_key(suffix);
    }
    false
}

fn is_flat_cluster_col(h: &str) -> bool {
    if matches!(h, "cluster" | "cluster_name" | "cluster-name") {
        return true;
    }
    if let Some(suffix) = strip_tag_prefix(h) {
        return is_cluster_tag_key(suffix);
    }
    false
}

fn is_flat_capacity_tag_col(h: &str) -> bool {
    if let Some(suffix) = strip_tag_prefix(h) {
        return matches!(
            suffix,
            "karpenter.sh/capacity-type"
                | "capacity-type"
                | "capacity_type"
                | "eks.amazonaws.com/capacitytype"
        );
    }
    false
}

fn strip_tag_prefix(h: &str) -> Option<&str> {
    for prefix in [
        "resourcetags/user:",
        "resourcetags/aws:",
        "resourcetags/",
        "resource_tags_user_",
        "resource_tags_aws_",
        "resource_tags_",
        "labels.",
        "tags.",
    ] {
        if let Some(rest) = h.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

fn is_namespace_tag_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    let k = k.strip_prefix("user:").unwrap_or(&k);
    matches!(
        k,
        "namespace"
            | "k8s-namespace"
            | "k8s_namespace"
            | "kubernetes-namespace"
            | "kubernetes_namespace"
            | "kubernetes.io/namespace"
            | "k8s.io/namespace"
            | "app.kubernetes.io/namespace"
            | "ns"
    )
}

fn is_cluster_tag_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    let k = k.strip_prefix("user:").unwrap_or(&k);
    let k = k.strip_prefix("aws:").unwrap_or(k);
    matches!(
        k,
        "cluster"
            | "cluster-name"
            | "cluster_name"
            | "k8s-cluster"
            | "k8s_cluster"
            | "k8s-cluster-name"
            | "kubernetes-cluster"
            | "kubernetes_cluster"
            | "eks:cluster-name"
            | "eks_cluster_name"
            | "goog-k8s-cluster-name"
            | "aks-managed-cluster-name"
    )
}

fn is_capacity_tag_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "karpenter.sh/capacity-type"
            | "eks.amazonaws.com/capacitytype"
            | "capacity-type"
            | "capacity_type"
            | "capacitytype"
            | "servicetype"
    )
}

fn first_non_empty<'a>(record: &'a csv::StringRecord, cols: &[usize]) -> Option<&'a str> {
    for &idx in cols {
        if let Some(val) = record.get(idx) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn parse_finite_f64(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_start_matches('$').replace(',', "");
    if cleaned.is_empty() {
        return None;
    }
    let val = cleaned.parse::<f64>().ok()?;
    val.is_finite().then_some(val)
}

fn extract_first_finite_number(record: &csv::StringRecord, cols: &[usize]) -> Option<f64> {
    for &idx in cols {
        if let Some(raw) = record.get(idx) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(val) = parse_finite_f64(trimmed) {
                return Some(val);
            }
        }
    }
    None
}

fn extract_net_cost(
    record: &csv::StringRecord,
    cols: &ColumnIndex,
    provider: BillingProviderKind,
) -> Result<f64, String> {
    let mut saw_non_empty = false;
    let mut base_cost: Option<f64> = None;

    for &idx in &cols.cost_cols {
        if let Some(raw) = record.get(idx) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            saw_non_empty = true;
            if let Some(val) = parse_finite_f64(trimmed) {
                base_cost = Some(val);
                break;
            }
        }
    }

    let Some(mut cost) = base_cost else {
        return if saw_non_empty {
            Err("invalid or non-finite cost value".to_owned())
        } else {
            Err("missing cost value".to_owned())
        };
    };

    if provider == BillingProviderKind::GcpBilling
        && let Some(raw_credits) = first_non_empty(record, &cols.credits_cols)
    {
        cost += parse_gcp_credits_sum(raw_credits);
    }

    if !cost.is_finite() {
        return Err("computed net cost is non-finite".to_owned());
    }
    Ok(cost)
}

fn parse_gcp_credits_sum(raw: &str) -> f64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "[]" || trimmed == "{}" {
        return 0.0;
    }
    if let Some(val) = parse_finite_f64(trimmed) {
        return val;
    }
    let Ok(json) = serde_json::from_str::<Value>(trimmed) else {
        return 0.0;
    };
    match json {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()).unwrap_or(0.0),
        Value::Object(map) => extract_credit_amount(&map),
        Value::Array(items) => {
            let mut total = 0.0;
            for item in items {
                if let Some(map) = item.as_object() {
                    total += extract_credit_amount(map);
                }
            }
            total
        }
        _ => 0.0,
    }
}

fn extract_credit_amount(map: &serde_json::Map<String, Value>) -> f64 {
    let Some(v) = map.get("amount") else {
        return 0.0;
    };
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()).unwrap_or(0.0),
        Value::String(s) => parse_finite_f64(s).unwrap_or(0.0),
        _ => 0.0,
    }
}

fn extract_usage_hours(record: &csv::StringRecord, cols: &ColumnIndex) -> f64 {
    let Some(amount) = extract_first_finite_number(record, &cols.usage_amount_cols) else {
        return 0.0;
    };
    if amount <= 0.0 {
        return 0.0;
    }
    let unit = first_non_empty(record, &cols.usage_unit_cols)
        .unwrap_or("hrs")
        .to_ascii_lowercase();
    match unit.as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => amount / 3600.0,
        "m" | "min" | "mins" | "minute" | "minutes" => amount / 60.0,
        "h" | "hr" | "hrs" | "hour" | "hours" | "1 hour" | "1 hr" | "instance-hour"
        | "instance-hours" | "vcpu-hour" | "vcpu-hours" | "core-hour" | "core-hours"
        | "gpu-hour" | "gpu-hours" => amount,
        "d" | "day" | "days" | "1 day" => amount * 24.0,
        _ => 0.0,
    }
}

fn extract_instance_type(
    record: &csv::StringRecord,
    cols: &ColumnIndex,
    raw_usage_type: &str,
    raw_sku: Option<&str>,
) -> Option<String> {
    if let Some(explicit) = first_non_empty(record, &cols.instance_type_cols) {
        return Some(explicit.to_owned());
    }
    // AWS CUR usage types frequently encode `<REGION>-(Box|Spot)Usage:<instance-type>`.
    if let Some((_, after_colon)) = raw_usage_type.split_once(':') {
        let candidate = after_colon.trim();
        if !candidate.is_empty() && candidate.contains('.') {
            return Some(candidate.to_owned());
        }
    }
    // Fallback for JSON AdditionalInfo in Azure Cost exports (`ServiceType`).
    for &idx in &cols.json_tag_cols {
        if let Some(raw) = record.get(idx)
            && let Some(val) = parse_tag_json(raw)
            && let Some(st) = val.get("ServiceType").and_then(Value::as_str)
            && !st.trim().is_empty()
        {
            return Some(st.trim().to_owned());
        }
    }
    // Generic fallback when SKU looks like a VM family token (e.g. `m6i.xlarge`, `Standard_D4s_v5`).
    if let Some(sku) = raw_sku {
        let s = sku.trim();
        if !s.is_empty() && !s.contains(' ') && (s.contains('.') || s.starts_with("Standard_")) {
            return Some(s.to_owned());
        }
    }
    None
}

fn compose_service_or_sku(
    service: Option<&str>,
    sku: Option<&str>,
    resource: Option<&str>,
) -> String {
    match (service, sku) {
        (Some(svc), Some(sk)) if !svc.eq_ignore_ascii_case(sk) => format!("{svc} / {sk}"),
        (Some(svc), _) => svc.to_owned(),
        (None, Some(sk)) => sk.to_owned(),
        (None, None) => resource.unwrap_or("unspecified").to_owned(),
    }
}

fn extract_k8s_tags(
    record: &csv::StringRecord,
    _norm_headers: &[String],
    cols: &ColumnIndex,
) -> (Option<String>, Option<String>, Option<String>) {
    let mut cluster = first_non_empty(record, &cols.cluster_tag_cols).map(str::to_owned);
    let mut namespace = first_non_empty(record, &cols.ns_tag_cols).map(str::to_owned);
    let mut capacity = first_non_empty(record, &cols.capacity_tag_cols).map(str::to_owned);

    for &idx in &cols.json_tag_cols {
        if cluster.is_some() && namespace.is_some() && capacity.is_some() {
            break;
        }
        let Some(raw) = record.get(idx) else {
            continue;
        };
        let Some(parsed) = parse_tag_json(raw) else {
            continue;
        };
        visit_tag_entries(&parsed, &mut cluster, &mut namespace, &mut capacity);
    }

    (cluster, namespace, capacity)
}

fn parse_tag_json(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return Some(val);
    }
    // Azure Cost Management frequently exports unbraced JSON properties: `"env": "prod", "ns": "api"`.
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') && trimmed.contains(':') {
        let wrapped = format!("{{{trimmed}}}");
        if let Ok(val) = serde_json::from_str::<Value>(&wrapped) {
            return Some(val);
        }
    }
    None
}

fn visit_tag_entries(
    val: &Value,
    cluster: &mut Option<String>,
    namespace: &mut Option<String>,
    capacity: &mut Option<String>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let Some(vs) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                if namespace.is_none() && is_namespace_tag_key(k) {
                    *namespace = Some(vs.to_owned());
                } else if cluster.is_none() && is_cluster_tag_key(k) {
                    *cluster = Some(vs.to_owned());
                } else if capacity.is_none() && is_capacity_tag_key(k) {
                    *capacity = Some(vs.to_owned());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let key = obj
                    .get("key")
                    .or_else(|| obj.get("Key"))
                    .or_else(|| obj.get("name"))
                    .and_then(Value::as_str);
                let val_str = obj
                    .get("value")
                    .or_else(|| obj.get("Value"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let (Some(k), Some(vs)) = (key, val_str) {
                    if namespace.is_none() && is_namespace_tag_key(k) {
                        *namespace = Some(vs.to_owned());
                    } else if cluster.is_none() && is_cluster_tag_key(k) {
                        *cluster = Some(vs.to_owned());
                    } else if capacity.is_none() && is_capacity_tag_key(k) {
                        *capacity = Some(vs.to_owned());
                    }
                }
            }
        }
        _ => {}
    }
}

fn detect_capacity_type(
    record: &csv::StringRecord,
    cols: &ColumnIndex,
    raw_usage_type: &str,
    raw_sku: &str,
    tag_capacity: Option<&str>,
) -> BillingCapacityType {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(t) = tag_capacity {
        candidates.push(t);
    }
    for &idx in &cols.capacity_cols {
        if let Some(v) = record.get(idx) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                candidates.push(trimmed);
            }
        }
    }
    for &idx in &cols.line_item_type_cols {
        if let Some(v) = record.get(idx) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                candidates.push(trimmed);
            }
        }
    }
    if !raw_usage_type.is_empty() {
        candidates.push(raw_usage_type);
    }
    if !raw_sku.is_empty() {
        candidates.push(raw_sku);
    }

    for cand in candidates {
        let lower = cand.to_ascii_lowercase();
        if lower.contains("spot")
            || lower.contains("preemptible")
            || lower.contains("low priority")
            || lower.contains("lowpriority")
        {
            return BillingCapacityType::Spot;
        }
        if lower.contains("savingsplan")
            || lower.contains("savings plan")
            || lower.contains("savings_plan")
            || lower.contains("reserved")
            || lower.contains("discountedusage")
            || lower.contains("committed use")
            || lower.contains("reservation")
            || lower == "cud"
            || lower == "ri"
        {
            return BillingCapacityType::ReservedOrSavingsPlan;
        }
        if lower.contains("ondemand")
            || lower.contains("on-demand")
            || lower.contains("on demand")
            || lower.contains("on_demand")
            || lower.contains("boxusage")
            || lower == "regular"
        {
            return BillingCapacityType::OnDemand;
        }
    }

    BillingCapacityType::Unknown
}

fn cluster_tag_matches(tag_cluster: &str, snapshot: &ClusterSnapshot) -> bool {
    let t = tag_cluster.trim();
    t.eq_ignore_ascii_case(snapshot.cluster_name.trim())
        || t.eq_ignore_ascii_case(snapshot.cluster_id.as_str().trim())
}

fn parse_billing_timestamp_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Some(ms) = parse_rfc3339_epoch_ms(s) {
        return Some(ms);
    }
    // Support YYYY-MM-DD (common in Azure & generic CSV exports).
    if s.len() == 10 && s.is_ascii() {
        let b = s.as_bytes();
        if b.get(4) == Some(&b'-') && b.get(7) == Some(&b'-') {
            let year = s.get(0..4)?.parse::<i64>().ok()?;
            let month = s.get(5..7)?.parse::<u32>().ok()?;
            let day = s.get(8..10)?.parse::<u32>().ok()?;
            if (1..=12).contains(&month) && (1..=31).contains(&day) {
                return days_from_civil(year, month, day)
                    .checked_mul(86_400)
                    .and_then(|sec| sec.checked_mul(1_000));
            }
        }
    }
    None
}

fn compute_period_hours(
    min_start_ms: Option<i64>,
    max_end_ms: Option<i64>,
    pricing: &LocalPricingConfig,
) -> f64 {
    let fallback = if pricing.hours_per_month.is_finite() && pricing.hours_per_month > 0.0 {
        pricing.hours_per_month
    } else {
        DEFAULT_HOURS_PER_MONTH
    };
    if let (Some(start), Some(end)) = (min_start_ms, max_end_ms)
        && end > start
    {
        let hrs = (end - start) as f64 / 3_600_000.0;
        if hrs.is_finite() && hrs >= 1.0 {
            return hrs;
        }
    }
    fallback
}

fn build_effective_rates(
    provider: BillingProviderKind,
    rate_acc: BTreeMap<RateKey, RateAccum>,
) -> Vec<BillingEffectiveRate> {
    let mut rates: Vec<BillingEffectiveRate> = rate_acc
        .into_iter()
        .filter(|(_, acc)| acc.total_usage_hours > 0.0)
        .map(|(k, acc)| {
            let effective_hourly_usd = acc.total_billed_usd / acc.total_usage_hours;
            let list_hourly_usd = acc
                .has_list_cost
                .then(|| acc.total_list_usd / acc.total_usage_hours);
            let effective_discount_pct = list_hourly_usd.and_then(|list_hr| {
                (list_hr > 0.0).then(|| round_pct((1.0 - (effective_hourly_usd / list_hr)) * 100.0))
            });
            BillingEffectiveRate {
                provider,
                region: k.region,
                instance_type: k.instance_type,
                capacity_type: k.capacity_type.0,
                effective_hourly_usd: round_rate(effective_hourly_usd),
                list_hourly_usd: list_hourly_usd.map(round_rate),
                effective_discount_pct,
                total_usage_hours: round_usd(acc.total_usage_hours),
                total_billed_usd: round_usd(acc.total_billed_usd),
                row_count: acc.row_count,
            }
        })
        .collect();

    rates.sort_by(|a, b| {
        b.total_billed_usd
            .total_cmp(&a.total_billed_usd)
            .then_with(|| a.region.cmp(&b.region))
            .then_with(|| a.instance_type.cmp(&b.instance_type))
    });
    rates.truncate(MAX_BILLING_RECONCILIATION_ROWS);
    rates
}

fn estimate_namespace_costs(
    snapshot: &ClusterSnapshot,
    pricing: &LocalPricingConfig,
    period_hours: f64,
) -> BTreeMap<String, f64> {
    let mut estimates = BTreeMap::new();
    for row in compute_namespace_capacity(snapshot) {
        let Some(ns) = row.namespace else {
            continue;
        };
        let cpu_cores = row.cpu_request_m as f64 / 1000.0;
        let mem_gib = row.mem_request_bytes as f64 / BYTES_PER_GIB;
        let gpu_count = row.gpu_count.unwrap_or(0) as f64;
        let hourly = cpu_cores * pricing.cpu_per_core_hour_usd
            + mem_gib * pricing.memory_per_gib_hour_usd
            + gpu_count * pricing.gpu_per_hour_usd;
        let est = (hourly * period_hours).max(0.0);
        estimates.insert(ns, est);
    }
    estimates
}

fn reconcile_namespaces_and_orphans(
    ns_acc: BTreeMap<NamespaceKey, NamespaceAccum>,
    untagged_acc: BTreeMap<OrphanKey, OrphanAccum>,
    unknown_cluster_acc: BTreeMap<OrphanKey, OrphanAccum>,
    snapshot: Option<&ClusterSnapshot>,
    pricing: &LocalPricingConfig,
    period_hours: f64,
    total_billed_usd: f64,
) -> (
    Vec<BillingNamespaceReconciliationRow>,
    Vec<BillingOrphanSpendEntry>,
    f64,
    f64,
) {
    let cluster_estimates: BTreeMap<String, f64> = snapshot
        .map(|s| estimate_namespace_costs(s, pricing, period_hours))
        .unwrap_or_default();

    let mut cluster_ns_set: BTreeSet<String> = cluster_estimates.keys().cloned().collect();
    if let Some(snap) = snapshot {
        for ns in &snap.namespaces {
            cluster_ns_set.insert(ns.clone());
        }
    }

    let mut ns_rows: Vec<BillingNamespaceReconciliationRow> = Vec::new();
    let mut unknown_ns_acc: BTreeMap<OrphanKey, OrphanAccum> = BTreeMap::new();
    let mut matched_ns: BTreeSet<String> = BTreeSet::new();
    let mut tagged_billed_usd = 0.0;
    let mut untagged_or_orphan_usd = 0.0;

    let merged_ns_acc: BTreeMap<NamespaceKey, NamespaceAccum> = if let Some(snap) = snapshot {
        let mut merged: BTreeMap<NamespaceKey, NamespaceAccum> = BTreeMap::new();
        for (key, acc) in ns_acc {
            let cluster_ok = match key.cluster_match.as_deref() {
                Some(tag_c) => cluster_tag_matches(tag_c, snap),
                None => true,
            };
            let target_key = if cluster_ok {
                NamespaceKey {
                    cluster_match: Some(snap.cluster_name.clone()),
                    namespace: key.namespace,
                }
            } else {
                key
            };
            let entry = merged.entry(target_key).or_default();
            entry.billed_usd += acc.billed_usd;
            entry.row_count = entry.row_count.saturating_add(acc.row_count);
            if entry.sample_service.is_empty() {
                entry.sample_service = acc.sample_service;
                entry.sample_region = acc.sample_region;
                entry.sample_instance_type = acc.sample_instance_type;
            }
        }
        merged
    } else {
        ns_acc
    };

    for (key, acc) in merged_ns_acc {
        let cluster_ok = match (snapshot, key.cluster_match.as_deref()) {
            (Some(snap), Some(tag_c)) => cluster_tag_matches(tag_c, snap),
            _ => true,
        };
        let in_cluster =
            snapshot.is_some() && cluster_ok && cluster_ns_set.contains(&key.namespace);

        let estimated_usd = if in_cluster && matched_ns.insert(key.namespace.clone()) {
            cluster_estimates
                .get(&key.namespace)
                .copied()
                .unwrap_or(0.0)
        } else {
            0.0
        };

        let variance_usd = acc.billed_usd - estimated_usd;
        let variance_pct =
            (estimated_usd > 0.0).then(|| round_pct((variance_usd / estimated_usd) * 100.0));

        if snapshot.is_some() && !in_cluster {
            let reason = if cluster_ok {
                "unknown_namespace"
            } else {
                "unknown_cluster"
            };
            let ok = OrphanKey {
                reason: reason.to_owned(),
                service_or_sku: if acc.sample_service.is_empty() {
                    key.namespace.clone()
                } else {
                    acc.sample_service
                },
                region: if acc.sample_region.is_empty() {
                    "unknown".to_owned()
                } else {
                    acc.sample_region
                },
                instance_type: acc.sample_instance_type,
            };
            let entry = unknown_ns_acc.entry(ok).or_default();
            entry.billed_usd += acc.billed_usd;
            entry.row_count = entry.row_count.saturating_add(acc.row_count);
            untagged_or_orphan_usd += acc.billed_usd;
        } else {
            tagged_billed_usd += acc.billed_usd;
        }

        if snapshot.is_none() || cluster_ok {
            ns_rows.push(BillingNamespaceReconciliationRow {
                cluster_match: key.cluster_match,
                namespace: key.namespace,
                billed_usd: round_usd(acc.billed_usd),
                estimated_usd: round_usd(estimated_usd),
                variance_usd: round_usd(variance_usd),
                variance_pct,
                attribution_source: CostAttributionSource::ReconciledLocalCsv,
                matched_in_cluster: in_cluster,
                row_count: acc.row_count,
            });
        }
    }

    // Add active cluster namespaces that had no matching billing CSV rows.
    if let Some(snap) = snapshot {
        for (ns, est) in &cluster_estimates {
            if matched_ns.contains(ns) {
                continue;
            }
            ns_rows.push(BillingNamespaceReconciliationRow {
                cluster_match: Some(snap.cluster_name.clone()),
                namespace: ns.clone(),
                billed_usd: 0.0,
                estimated_usd: round_usd(*est),
                variance_usd: round_usd(-*est),
                variance_pct: (*est > 0.0).then_some(-100.0),
                attribution_source: CostAttributionSource::EstimatedStaticPricing,
                matched_in_cluster: true,
                row_count: 0,
            });
        }
    }

    ns_rows.sort_by(|a, b| {
        b.billed_usd
            .total_cmp(&a.billed_usd)
            .then_with(|| b.estimated_usd.total_cmp(&a.estimated_usd))
            .then_with(|| a.namespace.cmp(&b.namespace))
    });
    ns_rows.truncate(MAX_BILLING_RECONCILIATION_ROWS);

    let mut orphans: Vec<BillingOrphanSpendEntry> = Vec::new();
    let denom = if total_billed_usd.abs() > f64::EPSILON {
        total_billed_usd
    } else {
        0.0
    };

    for map in [untagged_acc, unknown_cluster_acc] {
        for (k, acc) in map {
            untagged_or_orphan_usd += acc.billed_usd;
            let pct_of_total = if denom > 0.0 {
                round_pct((acc.billed_usd / denom) * 100.0)
            } else {
                0.0
            };
            orphans.push(BillingOrphanSpendEntry {
                reason: k.reason,
                service_or_sku: k.service_or_sku,
                region: k.region,
                instance_type: k.instance_type,
                billed_usd: round_usd(acc.billed_usd),
                pct_of_total,
                row_count: acc.row_count,
            });
        }
    }
    for (k, acc) in unknown_ns_acc {
        let pct_of_total = if denom > 0.0 {
            round_pct((acc.billed_usd / denom) * 100.0)
        } else {
            0.0
        };
        orphans.push(BillingOrphanSpendEntry {
            reason: k.reason,
            service_or_sku: k.service_or_sku,
            region: k.region,
            instance_type: k.instance_type,
            billed_usd: round_usd(acc.billed_usd),
            pct_of_total,
            row_count: acc.row_count,
        });
    }

    orphans.sort_by(|a, b| {
        b.billed_usd
            .total_cmp(&a.billed_usd)
            .then_with(|| a.reason.cmp(&b.reason))
            .then_with(|| a.service_or_sku.cmp(&b.service_or_sku))
    });
    orphans.truncate(MAX_BILLING_RECONCILIATION_ROWS);

    (ns_rows, orphans, tagged_billed_usd, untagged_or_orphan_usd)
}

fn derive_calibrated_pricing(
    snapshot: &ClusterSnapshot,
    rates: &[BillingEffectiveRate],
    base_pricing: &LocalPricingConfig,
) -> Option<LocalPricingConfig> {
    if rates.is_empty() {
        return None;
    }

    let mut weighted_effective_hourly = 0.0;
    let mut weighted_static_hourly = 0.0;
    let mut matched_nodes = 0usize;

    for node in resources_of_kind(snapshot, "Node") {
        let Some(inst) = node
            .labels
            .get("node.kubernetes.io/instance-type")
            .or_else(|| node.labels.get("beta.kubernetes.io/instance-type"))
        else {
            continue;
        };
        let region = node
            .labels
            .get("topology.kubernetes.io/region")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/region"))
            .map(String::as_str);

        let matching: Vec<&BillingEffectiveRate> = rates
            .iter()
            .filter(|r| {
                r.instance_type.eq_ignore_ascii_case(inst)
                    && r.total_usage_hours > 0.0
                    && r.effective_hourly_usd > 0.0
                    && (region.is_none()
                        || r.region.eq_ignore_ascii_case("unknown")
                        || region.is_some_and(|reg| r.region.eq_ignore_ascii_case(reg)))
            })
            .collect();

        if matching.is_empty() {
            continue;
        }
        let sum_hrs: f64 = matching.iter().map(|r| r.total_usage_hours).sum();
        let sum_usd: f64 = matching.iter().map(|r| r.total_billed_usd).sum();
        if sum_hrs <= 0.0 || sum_usd <= 0.0 {
            continue;
        }
        let eff_node_hr = sum_usd / sum_hrs;

        let (cpu_m, mem_b, _pods, gpu) = extract_node_allocatable(node);
        let static_node_hr = (cpu_m as f64 / 1000.0) * base_pricing.cpu_per_core_hour_usd
            + (mem_b as f64 / BYTES_PER_GIB) * base_pricing.memory_per_gib_hour_usd
            + (gpu as f64) * base_pricing.gpu_per_hour_usd;
        if static_node_hr <= 0.0 || !static_node_hr.is_finite() {
            continue;
        }

        weighted_effective_hourly += eff_node_hr;
        weighted_static_hourly += static_node_hr;
        matched_nodes = matched_nodes.saturating_add(1);
    }

    if matched_nodes == 0 || weighted_static_hourly <= 0.0 || weighted_effective_hourly <= 0.0 {
        return None;
    }

    let ratio = weighted_effective_hourly / weighted_static_hourly;
    if !ratio.is_finite() || ratio <= 0.0 {
        return None;
    }

    Some(LocalPricingConfig {
        cpu_per_core_hour_usd: round_rate(base_pricing.cpu_per_core_hour_usd * ratio),
        memory_per_gib_hour_usd: round_rate(base_pricing.memory_per_gib_hour_usd * ratio),
        gpu_per_hour_usd: round_rate(base_pricing.gpu_per_hour_usd * ratio),
        hours_per_month: if base_pricing.hours_per_month.is_finite()
            && base_pricing.hours_per_month > 0.0
        {
            base_pricing.hours_per_month
        } else {
            DEFAULT_HOURS_PER_MONTH
        },
    })
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(msg);
    }
}

fn round_usd(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10_000.0).round() / 10_000.0
    } else {
        0.0
    }
}

fn round_rate(v: f64) -> f64 {
    if v.is_finite() {
        (v * 1_000_000.0).round() / 1_000_000.0
    } else {
        0.0
    }
}

fn round_pct(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        0.0
    }
}

fn provider_label(provider: BillingProviderKind) -> &'static str {
    match provider {
        BillingProviderKind::AutoDetect => "auto",
        BillingProviderKind::AwsCur => "aws_cur",
        BillingProviderKind::GcpBilling => "gcp_billing",
        BillingProviderKind::AzureCost => "azure_cost",
        BillingProviderKind::Generic => "generic",
    }
}

fn capacity_label(cap: BillingCapacityType) -> &'static str {
    match cap {
        BillingCapacityType::OnDemand => "on_demand",
        BillingCapacityType::Spot => "spot",
        BillingCapacityType::ReservedOrSavingsPlan => "reserved_or_savings_plan",
        BillingCapacityType::Unknown => "unknown",
    }
}

fn attribution_label(src: CostAttributionSource) -> &'static str {
    match src {
        CostAttributionSource::EstimatedStaticPricing => "estimated_static_pricing",
        CostAttributionSource::OpenCostLive => "opencost_live",
        CostAttributionSource::ReconciledLocalCsv => "reconciled_local_csv",
    }
}

fn compute_deterministic_import_id(
    provider: BillingProviderKind,
    source_filename: &str,
    now_epoch_ms: i64,
    bytes: &[u8],
    parsed_rows: u64,
) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |data: &[u8]| {
        for &b in data {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(provider_label(provider).as_bytes());
    feed(source_filename.as_bytes());
    feed(&now_epoch_ms.to_le_bytes());
    feed(&(bytes.len() as u64).to_le_bytes());
    feed(&parsed_rows.to_le_bytes());
    let sample_len = bytes.len().min(512);
    feed(&bytes[..sample_len]);
    if bytes.len() > sample_len {
        let tail_start = bytes.len().saturating_sub(512);
        feed(&bytes[tail_start..]);
    }
    format!("bill-{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::ClusterId;

    #[test]
    fn unknown_cluster_is_idempotent_across_repeated_reconciles() {
        let csv = concat!(
            "cluster,namespace,cost,currency,usage_hours\n",
            "prod-eks,payments,20.00,USD,10\n",
            "other-cluster,payments,6.00,USD,5\n"
        );
        let pricing = LocalPricingConfig::default();
        let initial = parse_and_reconcile_billing_csv(
            csv.as_bytes(),
            BillingProviderKind::Generic,
            "b.csv",
            None,
            None,
            &pricing,
            1_700_000_000_000,
        )
        .unwrap();
        let snap = ClusterSnapshot {
            cluster_id: ClusterId::new("prod-eks"),
            cluster_name: "prod-eks".to_owned(),
            namespaces: vec!["payments".to_owned()],
            ..ClusterSnapshot::default()
        };
        let r1 = reconcile_billing_report_with_snapshot(&initial, Some(&snap), &pricing);
        let r2 = reconcile_billing_report_with_snapshot(&r1, Some(&snap), &pricing);
        assert!((r1.summary.untagged_or_orphan_usd - 6.0).abs() < 1e-4);
        assert!((r2.summary.untagged_or_orphan_usd - 6.0).abs() < 1e-4);
        assert_eq!(r1.orphan_spend.len(), 1);
        assert_eq!(r2.orphan_spend.len(), 1);
    }

    #[test]
    fn extract_usage_hours_returns_zero_for_non_time_units() {
        let cols = ColumnIndex {
            usage_amount_cols: vec![0],
            usage_unit_cols: vec![1],
            ..ColumnIndex::default()
        };
        let gb_row = csv::StringRecord::from(vec!["500", "GB"]);
        let req_row = csv::StringRecord::from(vec!["10000", "Requests"]);
        let hr_row = csv::StringRecord::from(vec!["2", "Hrs"]);
        let day_row = csv::StringRecord::from(vec!["1", "days"]);
        assert_eq!(extract_usage_hours(&gb_row, &cols), 0.0);
        assert_eq!(extract_usage_hours(&req_row, &cols), 0.0);
        assert_eq!(extract_usage_hours(&hr_row, &cols), 2.0);
        assert_eq!(extract_usage_hours(&day_row, &cols), 24.0);
    }
}
