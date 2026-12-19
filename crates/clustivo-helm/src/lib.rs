//! Layer 1 pure-Rust Helm v3 release decoder, revision diffing, Helm CLI orchestrator,
//! and Argo CD / Flux GitOps adapters.

pub mod cli;
pub mod decoder;
pub mod diff;
pub mod gitops;

pub use cli::{
    HelmChartOptions, HelmCli, HelmCliError, HelmCliScope, HelmCommandOutput, HelmRepoEntry,
    HelmSearchEntry, build_install_args, build_repo_add_args, build_rollback_args,
    build_template_args, build_uninstall_args, build_upgrade_args,
};
pub use decoder::{
    HELM_RELEASE_NAME_PREFIX, MAX_HELM_RELEASE_BYTES, decode_helm_configmap_data,
    decode_helm_configmap_data_with_limit, decode_helm_secret_data,
    decode_helm_secret_data_with_limit, decode_helm_storage_object, parse_helm_storage_name,
    parse_rfc3339_epoch_ms,
};
pub use diff::{HelmDiffHunk, diff_helm_revisions, diff_hunks, diff_text, format_unified_diff};
pub use gitops::{
    FluxGitRepositorySummary, GitOpsAppDetail, GitOpsManagedResource, argocd_refresh_patch,
    flux_reconcile_patch, flux_suspend_patch, parse_argocd_application, parse_flux_git_repository,
    parse_flux_helm_release, parse_flux_kustomization, parse_gitops_object,
};
