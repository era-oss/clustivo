//! Layer 0.5 OS paths, keychain backend, bundled SQLite WAL + atomic TOML persistence,
//! read-only SSH config host discovery, cross-platform OS clipboard/browser/export helpers,
//! and process helpers for Clustivo.

pub mod keychain;
pub mod os_utils;
pub mod paths;
pub mod process;
pub mod ssh_config;
pub mod store;
pub mod updater;

pub use keychain::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, MockKeychainBackend, OsKeychainBackend,
};
pub use os_utils::{
    ClipboardBackend, InMemoryClipboard, OsClipboardBackend, bump_clipboard_generation,
    copy_to_clipboard, copy_to_clipboard_with_auto_clear, copy_with_auto_clear_using,
    current_clipboard_generation, fill_os_random, open_external_url, validate_external_url,
    write_export_file_atomic,
};
pub use paths::{
    CLUSTIVO_HOME_ENV, StandardPaths, enforce_private_file_permissions, ensure_private_dir,
    resolve_os_home_dir,
};
pub use process::{
    command_no_window, detect_platform_profile, resolve_login_shell_path, split_kubeconfig_env,
    split_kubeconfig_env_for_mode, std_command_no_window,
};
pub use ssh_config::{
    discover_vscode_ssh_config_paths, parse_ssh_config_hosts, parse_ssh_config_str,
};
pub use store::{
    AuditLogEntry, KeymapsFile, LATEST_SCHEMA_VERSION, LocalStore, PluginsFile, PoliciesFile,
    PromQlFile, SanitizerSuppression, load_config_or_default, load_keymaps_or_default,
    load_plugins_or_default, load_policies_or_default, load_promql_snippets_or_default,
    read_toml_or_default, save_config_atomic, save_keymaps_atomic, save_plugins_atomic,
    save_policies_atomic, save_promql_snippets_atomic, ui_workspace_state_kv_key,
    upsert_keymap_binding, write_toml_atomic,
};
