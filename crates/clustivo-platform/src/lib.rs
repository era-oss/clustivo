//! Layer 0.5 OS paths, keychain backend, bundled SQLite WAL + atomic TOML persistence,
//! read-only SSH config host discovery, cross-platform OS clipboard/browser/export helpers,
//! and process helpers for Clustivo.

pub mod backup;
pub mod case_bundle;
pub mod daemon_transport;
pub mod diagnostics;
pub mod keychain;
pub mod kubeconfig_perms;
pub mod notifications;
pub mod oci_archive;
pub mod os_utils;
pub mod paths;
pub mod process;
pub mod slice_export;
pub mod ssh_config;
pub mod store;
pub mod sync_crypto;
pub mod sync_transport;
pub mod updater;

pub use backup::{MAX_ORPHAN_BACKUP_BUNDLES, write_orphan_backup_bundle};
pub use case_bundle::{
    CASE_FILE_EXTENSION, MAX_AGE_SCRYPT_WORK_FACTOR, MAX_BILLING_CSV_BYTES, MAX_CASE_FILE_BYTES,
    MAX_CASE_UNCOMPRESSED_BYTES, MIN_CASE_PASSPHRASE_LEN, open_case_bundle_bytes,
    read_bounded_local_file, read_case_bundle_file, seal_case_bundle_bytes, write_case_bundle_file,
};
pub use daemon_transport::{
    CLUSTIVO_DAEMON_CHILD_ENV, CLUSTIVO_DAEMON_SOCKET_ENV, CLUSTIVO_NO_DAEMON_ENV, DaemonEndpoint,
    DaemonListener, DaemonLock, DaemonStream, MAX_UNIX_SOCKET_PATH_BYTES, PidFileGuard,
    connect_stream, ensure_secure_socket_dir, init_startup_exe, is_daemon_child_env_set,
    is_no_daemon_env_set, is_pid_alive, is_transient_accept_error, remove_stale_socket_if_dead,
    resolve_daemon_endpoint, spawn_detached_daemon, startup_exe, terminate_pid,
};
pub use diagnostics::{
    BURST_DEDUP_WINDOW_MS, BreadcrumbRingBuffer, DEFAULT_BREADCRUMB_CAPACITY,
    DEFAULT_DIAGNOSTIC_RING_CAPACITY, DEFAULT_LOG_ROTATE_BYTES, DiagnosticRingBuffer,
    LOG_TAIL_MAX_BYTES, MAX_SAVED_DIAGNOSTIC_REPORTS, ScrubbingLogGuard, ScrubbingLogWriter,
    SuppressBenignUpstreamLayer, TracingDiagnosticLayer, clear_persisted_log_file,
    current_build_target, current_git_sha, current_session_id, global_breadcrumbs,
    global_diagnostic_ring, infer_app_error_source, init_process_session,
    install_diagnostic_panic_hook, load_logs_cleared_after, may_contain_secret,
    read_recent_log_file_after, read_recent_log_files_after, record_breadcrumb,
    redact_home_path_segments, rotate_log_file_if_oversized, save_logs_cleared_after,
    scrub_platform_secrets, try_open_log_file,
};
pub use keychain::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, MockKeychainBackend, OsKeychainBackend,
};
#[cfg(unix)]
pub use kubeconfig_perms::classify_unix_mode;
pub use kubeconfig_perms::{
    discover_kubeconfig_permission_paths, format_display_path, inspect_kubeconfig_permissions,
    inspect_kubeconfig_permissions_with_home, is_kubeconfig_yaml_file,
};
pub use notifications::{is_within_quiet_hours, send_desktop_notification};
pub use oci_archive::{
    MAX_OCI_ARCHIVE_BYTES, MAX_OCI_ENTRIES_PER_LAYER, MAX_OCI_LAYER_COMPRESSED_BYTES,
    MAX_OCI_LAYER_UNCOMPRESSED_BYTES, MAX_OCI_TOTAL_ENTRIES, MAX_OCI_TOTAL_UNCOMPRESSED_BYTES,
    OciPullCredentials, discover_local_oci_credentials, discover_local_oci_credentials_from_paths,
    fetch_oci_image_from_registry, parse_local_oci_tar_archive,
};
pub use os_utils::{
    ClipboardBackend, InMemoryClipboard, OsClipboardBackend, bump_clipboard_generation,
    copy_to_clipboard, copy_to_clipboard_with_auto_clear, copy_with_auto_clear_using,
    current_clipboard_generation, fill_os_random, gunzip_bounded, open_external_url,
    open_local_file_in_os, validate_external_url, write_export_file_atomic,
};
pub use paths::{
    CLUSTIVO_HOME_ENV, StandardPaths, enforce_private_file_permissions, ensure_private_dir,
    resolve_os_home_dir,
};
pub use process::{
    command_no_window, detect_platform_profile, find_binary_in_path, resolve_login_shell_path,
    split_kubeconfig_env, split_kubeconfig_env_for_mode, std_command_no_window,
};
pub use slice_export::{validate_relative_slice_path, write_sliced_gitops_directory};
pub use ssh_config::{
    discover_vscode_ssh_config_paths, parse_ssh_config_hosts, parse_ssh_config_str,
};
pub use store::{
    APP_ERROR_BURST_WINDOW_MS, AliasesFile, AuditLogEntry, KeymapsFile, LATEST_SCHEMA_VERSION,
    LocalStore, MAX_CUSTOM_THEME_FILE_BYTES, MAX_CUSTOM_THEMES, MAX_STORED_APP_ERROR_LOGS,
    PluginsFile, PoliciesFile, PromQlFile, SanitizerSuppression, ViewsFile,
    app_error_entry_matches_filter, compute_app_error_fingerprint, load_aliases_or_default,
    load_config_or_default, load_custom_themes, load_keymaps_or_default, load_plugins_or_default,
    load_policies_or_default, load_promql_snippets_or_default, load_views_or_default,
    merge_burst_detail, read_toml_or_default, save_aliases_atomic, save_config_atomic,
    save_custom_theme_atomic, save_keymaps_atomic, save_plugins_atomic, save_policies_atomic,
    save_promql_snippets_atomic, save_views_atomic, ui_workspace_state_kv_key,
    upsert_keymap_binding, validate_custom_theme, write_toml_atomic,
};
pub use sync_crypto::{
    DEFAULT_SYNC_KDF_ITERATIONS, MAX_SYNC_KDF_ITERATIONS, MIN_SYNC_KDF_ITERATIONS,
    SYNC_ENVELOPE_CIPHER, SYNC_ENVELOPE_KDF, SYNC_ENVELOPE_MAGIC, chacha20_xor, constant_time_eq,
    hkdf_expand_sha256, hkdf_expand_sha256_len, hkdf_extract_sha256, hmac_sha256,
    open_sync_envelope, pbkdf2_hmac_sha256, seal_sync_envelope, sign_aws_sigv4_headers,
};
pub use sync_transport::{
    MAX_SYNC_ENVELOPE_BYTES, git_sync_pull_and_read, git_sync_write_and_push,
    list_local_sync_envelopes, read_local_sync_envelope, s3_get_envelope, s3_put_envelope,
    sync_envelope_filename, validate_git_ref_name, validate_sync_endpoint_url,
    validate_sync_space_id, webdav_get_envelope, webdav_put_envelope, write_local_sync_envelope,
};
