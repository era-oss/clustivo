//! Comprehensive pure in-memory tests for `clustivo_analysis::billing_csv` (`P2-2`).

use std::collections::BTreeMap;
use std::sync::Arc;

use clustivo_analysis::{
    MAX_BILLING_CSV_BYTES, detect_billing_provider, neutralize_csv_formula_cell,
    parse_and_reconcile_billing_csv, reconcile_billing_report_with_snapshot,
    render_billing_reconciliation_csv,
};
use clustivo_types::{
    BillingCapacityType, BillingProviderKind, ClusterConnectionState, ClusterId, ClusterSnapshot,
    CostAttributionSource, LocalPricingConfig, ObjectKey, ResourceKindRef, ResourceRecord,
};
use serde_json::json;

fn make_snapshot_with_workloads() -> ClusterSnapshot {
    let cluster_id = ClusterId::from("eks-prod-1");
    let mut pod_payments = ResourceRecord {
        key: ObjectKey {
            cluster_id: cluster_id.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "payments-api-0".to_owned(),
            uid: "uid-pay-0".into(),
        },
        cpu_request_m: Some(2_000),
        mem_request_bytes: Some(4 * 1024 * 1024 * 1024),
        status_phase: "Running".to_owned(),
        ..ResourceRecord::default()
    };
    pod_payments.summary_json = Some(Arc::new(json!({
        "metadata": { "name": "payments-api-0", "namespace": "payments" },
        "spec": { "containers": [{ "name": "api" }] }
    })));

    let mut pod_search = ResourceRecord {
        key: ObjectKey {
            cluster_id: cluster_id.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("search".to_owned()),
            name: "search-0".to_owned(),
            uid: "uid-search-0".into(),
        },
        cpu_request_m: Some(1_000),
        mem_request_bytes: Some(2 * 1024 * 1024 * 1024),
        status_phase: "Running".to_owned(),
        ..ResourceRecord::default()
    };
    pod_search.summary_json = Some(Arc::new(json!({
        "metadata": { "name": "search-0", "namespace": "search" },
        "spec": { "containers": [{ "name": "search" }] }
    })));

    let mut node_labels = BTreeMap::new();
    node_labels.insert(
        "node.kubernetes.io/instance-type".to_owned(),
        "m6i.xlarge".to_owned(),
    );
    node_labels.insert(
        "topology.kubernetes.io/region".to_owned(),
        "us-east-1".to_owned(),
    );
    let node = ResourceRecord {
        key: ObjectKey {
            cluster_id: cluster_id.clone(),
            kind: ResourceKindRef::node(),
            namespace: None,
            name: "ip-10-0-1-10".to_owned(),
            uid: "uid-node-1".into(),
        },
        labels: node_labels,
        cpu_limit_m: Some(4_000),
        mem_limit_bytes: Some(16 * 1024 * 1024 * 1024),
        ..ResourceRecord::default()
    };

    let mut resources_by_kind = BTreeMap::new();
    resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        Arc::new(vec![pod_payments, pod_search]),
    );
    resources_by_kind.insert(
        ResourceKindRef::node().canonical_key(),
        Arc::new(vec![node]),
    );

    ClusterSnapshot {
        cluster_id,
        cluster_name: "prod-eks".to_owned(),
        connection_state: ClusterConnectionState::Connected,
        read_only: true,
        namespaces: vec!["payments".to_owned(), "search".to_owned()],
        resources_by_kind,
        ..ClusterSnapshot::default()
    }
}

#[test]
fn detects_all_four_billing_providers() {
    let aws1 = vec![
        "\u{feff}lineItem/UnblendedCost".to_owned(),
        "lineItem/UsageType".to_owned(),
        "lineItem/ResourceId".to_owned(),
    ];
    assert_eq!(detect_billing_provider(&aws1), BillingProviderKind::AwsCur);

    let aws2 = vec![
        "line_item_net_unblended_cost".to_owned(),
        "product_instance_type".to_owned(),
        "resource_tags_user_namespace".to_owned(),
    ];
    assert_eq!(detect_billing_provider(&aws2), BillingProviderKind::AwsCur);

    let gcp = vec![
        "cost".to_owned(),
        "credits".to_owned(),
        "currency".to_owned(),
        "labels".to_owned(),
        "service.description".to_owned(),
        "sku.description".to_owned(),
        "usage_start_time".to_owned(),
    ];
    assert_eq!(
        detect_billing_provider(&gcp),
        BillingProviderKind::GcpBilling
    );

    let azure = vec![
        "CostInBillingCurrency".to_owned(),
        "Tags".to_owned(),
        "ResourceId".to_owned(),
        "MeterCategory".to_owned(),
        "PricingModel".to_owned(),
    ];
    assert_eq!(
        detect_billing_provider(&azure),
        BillingProviderKind::AzureCost
    );

    let generic = vec![
        "cluster".to_owned(),
        "namespace".to_owned(),
        "cost".to_owned(),
        "currency".to_owned(),
        "resource".to_owned(),
        "capacity_type".to_owned(),
    ];
    assert_eq!(
        detect_billing_provider(&generic),
        BillingProviderKind::Generic
    );
}

#[test]
fn parses_aws_cur_1_0_with_quoted_tags_spot_and_ondemand_and_calibration() {
    let csv = concat!(
        "\u{feff}",
        "lineItem/UsageStartDate,lineItem/UsageEndDate,lineItem/UsageType,lineItem/UsageAmount,",
        "lineItem/UnblendedCost,pricing/publicOnDemandCost,pricing/term,product/region,",
        "product/instanceType,lineItem/ResourceId,resourceTags/user:namespace,resourceTags/aws:eks:cluster-name,",
        "resource_tags,lineItem/CurrencyCode\n",
        "2026-03-01T00:00:00Z,2026-03-31T23:59:59Z,USE1-BoxUsage:m6i.xlarge,100,15.00,20.00,",
        "OnDemand,us-east-1,m6i.xlarge,i-0abc111,payments,prod-eks,",
        "\"{\"\"note\"\":\"\"team, core\nline2\"\",\"\"env\"\":\"\"prod\"\"}\",USD\n",
        "2026-03-01T00:00:00Z,2026-03-31T23:59:59Z,USE1-SpotUsage:m6i.xlarge,50,3.00,10.00,",
        "Spot,us-east-1,m6i.xlarge,i-0abc222,,,\"[{\"\"key\"\":\"\"k8s-namespace\"\",\"\"value\"\":\"\"payments\"\"}]\",USD\n",
        "2026-03-01T00:00:00Z,2026-03-31T23:59:59Z,USE1-NatGateway-Bytes,10,4.50,4.50,",
        "OnDemand,us-east-1,,nat-0999,,,\"\",USD\n"
    );

    let snap = make_snapshot_with_workloads();
    let pricing = LocalPricingConfig::default();
    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "cur-2026-03.csv",
        Some("March CUR"),
        Some(&snap),
        &pricing,
        1_774_000_000_000,
    )
    .expect("CUR parse should succeed");

    assert_eq!(report.summary.provider, BillingProviderKind::AwsCur);
    assert_eq!(report.summary.total_rows_parsed, 3);
    assert_eq!(report.summary.skipped_rows, 0);
    assert!((report.summary.total_billed_usd - 22.50).abs() < 1e-4);
    assert!((report.summary.tagged_billed_usd - 18.00).abs() < 1e-4);
    assert!((report.summary.untagged_or_orphan_usd - 4.50).abs() < 1e-4);
    assert_eq!(report.summary.label, "March CUR");
    assert_eq!(report.cluster_id, Some(snap.cluster_id.clone()));

    let od = report
        .effective_rates
        .iter()
        .find(|r| r.capacity_type == BillingCapacityType::OnDemand)
        .expect("on-demand rate");
    assert!((od.effective_hourly_usd - 0.15).abs() < 1e-6);
    assert_eq!(od.list_hourly_usd, Some(0.20));
    assert_eq!(od.effective_discount_pct, Some(25.0));

    let spot = report
        .effective_rates
        .iter()
        .find(|r| r.capacity_type == BillingCapacityType::Spot)
        .expect("spot rate");
    assert!((spot.effective_hourly_usd - 0.06).abs() < 1e-6);
    assert_eq!(spot.effective_discount_pct, Some(70.0));

    let pay_row = report
        .namespace_rows
        .iter()
        .find(|r| r.namespace == "payments")
        .expect("payments namespace");
    assert!(pay_row.matched_in_cluster);
    assert_eq!(
        pay_row.attribution_source,
        CostAttributionSource::ReconciledLocalCsv
    );
    assert!((pay_row.billed_usd - 18.0).abs() < 1e-4);
    assert!(pay_row.estimated_usd > 0.0);
    assert!(pay_row.variance_pct.is_some());

    let search_row = report
        .namespace_rows
        .iter()
        .find(|r| r.namespace == "search")
        .expect("search namespace synthesized from snapshot");
    assert!(search_row.matched_in_cluster);
    assert_eq!(
        search_row.attribution_source,
        CostAttributionSource::EstimatedStaticPricing
    );
    assert_eq!(search_row.billed_usd, 0.0);
    assert!(search_row.estimated_usd > 0.0);
    assert_eq!(search_row.variance_pct, Some(-100.0));

    assert_eq!(report.orphan_spend.len(), 1);
    assert_eq!(report.orphan_spend[0].reason, "untagged");
    assert!((report.orphan_spend[0].billed_usd - 4.50).abs() < 1e-4);
    assert!((report.orphan_spend[0].pct_of_total - 20.0).abs() < 1e-2);

    let cal = report
        .calibrated_pricing
        .expect("node instance type match should yield calibrated pricing");
    assert!(cal.cpu_per_core_hour_usd > 0.0);
    assert!(cal.cpu_per_core_hour_usd < pricing.cpu_per_core_hour_usd);
}

#[test]
fn parses_aws_cur_2_0_snake_case_and_reserved_tier() {
    let csv = concat!(
        "line_item_net_unblended_cost,line_item_unblended_cost,line_item_usage_amount,",
        "line_item_usage_type,pricing_term,product_region,product_instance_type,",
        "resource_tags_user_namespace,line_item_currency_code\n",
        "12.00,20.00,100,USE1-BoxUsage:c6i.large,SavingsPlan,us-east-1,c6i.large,payments,USD\n"
    );

    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "cur2.csv",
        None,
        None,
        &LocalPricingConfig::default(),
        1_774_000_000_000,
    )
    .expect("CUR 2.0 parse should succeed");

    assert_eq!(report.summary.provider, BillingProviderKind::AwsCur);
    assert!((report.summary.total_billed_usd - 12.00).abs() < 1e-4);
    assert_eq!(report.effective_rates.len(), 1);
    assert_eq!(
        report.effective_rates[0].capacity_type,
        BillingCapacityType::ReservedOrSavingsPlan
    );
    assert!((report.effective_rates[0].effective_hourly_usd - 0.12).abs() < 1e-6);
}

#[test]
fn parses_gcp_billing_export_with_credits_and_array_labels() {
    let csv = concat!(
        "service.description,sku.description,cost,credits,currency,labels,location.region,",
        "usage.amount,usage.unit,usage_start_time,usage_end_time\n",
        "Compute Engine,N2 Preemptible Instance Core,10.00,",
        "\"[{\"\"amount\"\":-2.50},{\"\"amount\"\":\"\"-0.50\"\"}]\",USD,",
        "\"[{\"\"key\"\":\"\"k8s-namespace\"\",\"\"value\"\":\"\"payments\"\"},{\"\"key\"\":\"\"goog-k8s-cluster-name\"\",\"\"value\"\":\"\"prod-eks\"\"}]\",",
        "us-central1,7200,seconds,2026-03-01T00:00:00Z,2026-03-02T00:00:00Z\n"
    );

    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "gcp.csv",
        None,
        None,
        &LocalPricingConfig::default(),
        1_774_000_000_000,
    )
    .expect("GCP parse should succeed");

    assert_eq!(report.summary.provider, BillingProviderKind::GcpBilling);
    assert!((report.summary.total_billed_usd - 7.00).abs() < 1e-4);
    assert_eq!(report.namespace_rows.len(), 1);
    assert_eq!(report.namespace_rows[0].namespace, "payments");
    assert!((report.namespace_rows[0].billed_usd - 7.00).abs() < 1e-4);
}

#[test]
fn parses_azure_cost_management_with_unbraced_tags_and_spot() {
    let csv = concat!(
        "CostInBillingCurrency,BillingCurrency,Tags,ResourceId,MeterCategory,MeterName,",
        "ResourceLocation,PricingModel,Quantity,Date\n",
        "14.25,USD,\"\"\"namespace\"\": \"\"search\"\", \"\"cluster\"\": \"\"prod-eks\"\"\",",
        "/subscriptions/sub-1/rg/aks,Virtual Machines,Standard_D4s_v5,eastus,Spot,95,2026-03-05\n",
        "5.75,USD,\"\",/subscriptions/sub-1/rg/disk,Storage,Premium SSD,eastus,OnDemand,1,2026-03-05\n"
    );

    let snap = make_snapshot_with_workloads();
    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "azure.csv",
        None,
        Some(&snap),
        &LocalPricingConfig::default(),
        1_774_000_000_000,
    )
    .expect("Azure parse should succeed");

    assert_eq!(report.summary.provider, BillingProviderKind::AzureCost);
    assert!((report.summary.total_billed_usd - 20.00).abs() < 1e-4);
    assert!((report.summary.tagged_billed_usd - 14.25).abs() < 1e-4);
    assert!((report.summary.untagged_or_orphan_usd - 5.75).abs() < 1e-4);

    let vm_rate = report
        .effective_rates
        .iter()
        .find(|r| r.instance_type == "Standard_D4s_v5")
        .expect("Azure VM rate");
    assert_eq!(vm_rate.capacity_type, BillingCapacityType::Spot);
    assert!((vm_rate.effective_hourly_usd - 0.15).abs() < 1e-6);
}

#[test]
fn parses_generic_csv_and_handles_unknown_namespace_and_rereconcile() {
    let csv = concat!(
        "cluster,namespace,cost,currency,resource,capacity_type,usage_hours\n",
        "prod-eks,payments,25.00,USD,m6i.xlarge,on_demand,100\n",
        "prod-eks,legacy-ns,9.00,USD,c6i.large,spot,50\n",
        "other-cluster,payments,6.00,USD,c6i.large,spot,40\n"
    );

    let snap = make_snapshot_with_workloads();
    let pricing = LocalPricingConfig::default();
    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "generic.csv",
        None,
        Some(&snap),
        &pricing,
        1_774_000_000_000,
    )
    .expect("generic parse should succeed");

    assert_eq!(report.summary.provider, BillingProviderKind::Generic);
    assert!((report.summary.total_billed_usd - 40.00).abs() < 1e-4);
    assert!((report.summary.tagged_billed_usd - 25.00).abs() < 1e-4);
    assert!((report.summary.untagged_or_orphan_usd - 15.00).abs() < 1e-4);

    assert!(
        report
            .orphan_spend
            .iter()
            .any(|o| o.reason == "unknown_namespace" && (o.billed_usd - 9.0).abs() < 1e-4)
    );
    assert!(
        report
            .orphan_spend
            .iter()
            .any(|o| o.reason == "unknown_cluster" && (o.billed_usd - 6.0).abs() < 1e-4)
    );

    // Re-reconcile against a snapshot where `legacy-ns` now exists!
    let mut updated = snap;
    updated.namespaces.push("legacy-ns".to_owned());
    let rerec = reconcile_billing_report_with_snapshot(&report, Some(&updated), &pricing);

    assert!((rerec.summary.tagged_billed_usd - 34.00).abs() < 1e-4);
    assert!((rerec.summary.untagged_or_orphan_usd - 6.00).abs() < 1e-4);
    assert!(
        rerec
            .orphan_spend
            .iter()
            .all(|o| o.reason != "unknown_namespace")
    );
    assert!(
        rerec
            .namespace_rows
            .iter()
            .any(|r| r.namespace == "legacy-ns" && r.matched_in_cluster)
    );
}

#[test]
fn tolerates_malformed_and_flexible_rows_cleanly() {
    let csv = concat!(
        "cluster,namespace,cost,currency,resource,capacity_type\n",
        "prod-eks,payments,10.00,USD,m6i.xlarge,on_demand\n",
        "prod-eks,payments,not-a-number,USD,m6i.xlarge,on_demand\n",
        "prod-eks,payments,NaN,USD,m6i.xlarge,on_demand\n",
        "prod-eks,payments,inf,USD,m6i.xlarge,on_demand\n",
        "prod-eks,payments,5.00\n",
        "prod-eks,payments,2.50,USD,m6i.xlarge,on_demand,extra-col\n"
    );

    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "messy.csv",
        None,
        None,
        &LocalPricingConfig::default(),
        1_774_000_000_000,
    )
    .expect("malformed rows should be tolerated cleanly");

    assert_eq!(report.summary.total_rows_parsed, 3);
    assert_eq!(report.summary.skipped_rows, 3);
    assert!((report.summary.total_billed_usd - 17.50).abs() < 1e-4);
    assert!(!report.warnings.is_empty());
}

#[test]
fn rejects_oversized_and_empty_csv_payloads() {
    let err = parse_and_reconcile_billing_csv(
        b"",
        BillingProviderKind::AutoDetect,
        "empty.csv",
        None,
        None,
        &LocalPricingConfig::default(),
        0,
    )
    .expect_err("empty CSV must fail");
    assert_eq!(err.kind, clustivo_types::ErrorKind::Validation);

    let oversized = vec![b'a'; MAX_BILLING_CSV_BYTES + 1];
    let err = parse_and_reconcile_billing_csv(
        &oversized,
        BillingProviderKind::AutoDetect,
        "huge.csv",
        None,
        None,
        &LocalPricingConfig::default(),
        0,
    )
    .expect_err("oversized CSV must fail");
    assert_eq!(err.kind, clustivo_types::ErrorKind::Validation);
}

#[test]
fn neutralizes_owasp_csv_formula_injection_on_export() {
    assert_eq!(
        neutralize_csv_formula_cell("=cmd|'/C calc'!A0"),
        "'=cmd|'/C calc'!A0"
    );
    assert_eq!(neutralize_csv_formula_cell("+SUM(1,1)"), "'+SUM(1,1)");
    assert_eq!(neutralize_csv_formula_cell("-1+1"), "'-1+1");
    assert_eq!(neutralize_csv_formula_cell("@SUM(A1)"), "'@SUM(A1)");
    assert_eq!(neutralize_csv_formula_cell("\t=1"), "'\t=1");
    assert_eq!(neutralize_csv_formula_cell("\r=1"), "'\r=1");
    assert_eq!(
        neutralize_csv_formula_cell("  =HYPERLINK(\"https://evil\")"),
        "'  =HYPERLINK(\"https://evil\")"
    );
    assert_eq!(neutralize_csv_formula_cell("payments\0api"), "paymentsapi");
    assert_eq!(neutralize_csv_formula_cell("payments"), "payments");

    let csv = concat!(
        "cluster,namespace,cost,currency,resource,capacity_type,usage_hours\n",
        "\"=cmd|'/C calc'!A0\",\"+SUM(1,1)\",10.00,USD,\"@evil,a.sku\",on_demand,10\n",
        "\"\",\"\",5.00,USD,\"  =HYPERLINK(\"\"https://evil\"\")\",spot,5\n"
    );

    let report = parse_and_reconcile_billing_csv(
        csv.as_bytes(),
        BillingProviderKind::AutoDetect,
        "injection.csv",
        None,
        None,
        &LocalPricingConfig::default(),
        1_774_000_000_000,
    )
    .expect("import should succeed");

    let exported = render_billing_reconciliation_csv(&report).expect("export should succeed");
    assert!(exported.contains("'=cmd|'/C calc'!A0"));
    assert!(exported.contains("'+SUM(1,1)"));
    assert!(exported.contains("'@evil,a.sku"));
    assert!(exported.contains("'=HYPERLINK(\"\"https://evil\"\")"));

    // Verify rendered CSV parses cleanly back via RFC 4180 reader with zero unneutralized formulas.
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(exported.as_bytes());
    let mut saw_ns_row = false;
    let mut saw_rate_row = false;
    let mut saw_orphan_row = false;
    for result in rdr.records() {
        let rec = result.expect("exported CSV row must be valid RFC 4180");
        if rec.get(0) == Some("namespace_reconciliation") {
            saw_ns_row = true;
            assert_eq!(rec.get(2), Some("'=cmd|'/C calc'!A0"));
            assert_eq!(rec.get(3), Some("'+SUM(1,1)"));
        }
        if rec.get(0) == Some("effective_rate") {
            saw_rate_row = true;
            assert_eq!(rec.get(5), Some("'@evil,a.sku"));
        }
        if rec.get(0) == Some("orphan_spend") {
            saw_orphan_row = true;
            assert_eq!(rec.get(7), Some("'=HYPERLINK(\"https://evil\")"));
        }
    }
    assert!(saw_ns_row);
    assert!(saw_rate_row);
    assert!(saw_orphan_row);
}
