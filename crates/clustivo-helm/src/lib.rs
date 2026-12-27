//! Layer 1 pure-Rust Helm v3 release decoder, revision diffing, Helm CLI orchestrator,
//! `values.schema.json` dynamic form schema extractor, local manifest drift engine,
//! and Argo CD / Flux GitOps adapters.

pub mod argo_rollouts;
pub mod cli;
pub mod decoder;
pub mod diff;
pub mod flux;
pub mod flux_ext;
pub mod gitops;
pub mod live_drift;
pub mod local_drift;
pub mod schema;
pub mod template_preview;

pub use argo_rollouts::{
    argo_rollout_action_patch, build_argo_cd_dashboard_report, parse_argo_analysis,
    parse_argo_experiment, parse_argo_rollout, parse_argo_settings_snapshot,
};
pub use cli::{
    CliVersionSkewReport, HelmChartOptions, HelmCli, HelmCliError, HelmCliScope, HelmCommandOutput,
    HelmRepoEntry, HelmSearchEntry, HelmTemplateDryRunDiff, LocalManifestSource, SemVer,
    VersionSkewLevel, build_install_args, build_kustomize_args, build_repo_add_args,
    build_rollback_args, build_show_args, build_template_args, build_uninstall_args,
    build_upgrade_args, detect_local_manifest_source, detect_version_skew,
    extract_schema_json_from_show_all, parse_cli_warnings, parse_semver,
};
pub use decoder::{
    DecodedHelmRelease, HELM_RELEASE_NAME_PREFIX, MAX_HELM_RELEASE_BYTES,
    decode_helm_configmap_data, decode_helm_configmap_data_with_limit,
    decode_helm_configmap_data_with_schema, decode_helm_configmap_data_with_schema_limit,
    decode_helm_secret_data, decode_helm_secret_data_with_limit,
    decode_helm_secret_data_with_schema, decode_helm_secret_data_with_schema_limit,
    decode_helm_storage_object, decode_helm_storage_object_with_schema,
    extract_helm_release_schema, parse_helm_storage_name, parse_rfc3339_epoch_ms,
};
pub use diff::{HelmDiffHunk, diff_helm_revisions, diff_hunks, diff_text, format_unified_diff};
pub use flux::{
    FluxExtendedInputs, build_flux_dashboard_report, build_flux_dashboard_report_full,
    build_flux_lineage_graph, extract_flux_source_ref, flux_force_at_patch,
    parse_flux_notification, parse_flux_source,
};
pub use flux_ext::{
    build_reconciler_deep_dive, enrich_flux_lineage_full_stack,
    extract_flux_controllers_and_distribution, extract_suspension_attribution,
    join_inventory_with_snapshot, parse_flux_image_automation, parse_flux_input_provider,
    parse_flux_resource_set, redact_flux_values_json,
};
pub use gitops::{
    ArgoAppProjectSummary, ArgoApplicationSetSummary, ArgoGeneratorSummary, ArgoGroupKind,
    ArgoProjectDestination, ArgoStatusCondition, ArgoSyncResourceTarget, FluxGitRepositorySummary,
    GitOpsAppDetail, GitOpsManagedResource, argocd_refresh_patch, argocd_sync_patch,
    argocd_terminate_patch, build_gitops_fleet_matrix, flux_reconcile_patch, flux_suspend_patch,
    flux_suspend_patch_at, lookup_fleet_cell, parse_argocd_app_project, parse_argocd_application,
    parse_argocd_application_set, parse_flux_git_repository, parse_flux_helm_release,
    parse_flux_kustomization, parse_gitops_object,
};
pub use live_drift::{
    ExtractedHelmManifests, HelmManifestObject, REDACTED_SECRET_VALUE, compute_helm_live_drift,
    extract_helm_manifest_objects, redact_secret_manifest_values,
};
pub use local_drift::{
    LocalDriftOptions, LocalDriftReport, MAX_LOCAL_DRIFT_YAML_BYTES, RenderedLocalManifests,
    build_kustomize_build_args, canonicalize_manifest_json, compute_local_drift,
    diff_local_directory_against_cluster, format_drift_unified_diff, parse_yaml_documents,
    render_local_manifests, strip_volatile_manifest_fields,
};
pub use schema::{
    HelmValuesFormSchema, SchemaConstraints, SchemaFieldDescriptor, SchemaFieldType,
    extract_values_form_schema, extract_values_form_schema_from_str,
    validate_values_against_schema,
};
pub use template_preview::{
    TemplatePreviewOutput, build_kubectl_kustomize_preview_args,
    build_kustomize_build_preview_args, build_template_preview_args, collect_template_source_files,
    collect_template_source_files_with_limit, parse_rendered_template_docs,
    render_template_preview, resolve_contained_values_file, validate_set_override,
    validate_set_override_key,
};
