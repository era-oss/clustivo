//! Layer 0.5 OS paths, keychain backend, bundled SQLite WAL + atomic TOML persistence, and
//! cross-platform process helpers for Clustivo.

pub mod keychain;
pub mod paths;
pub mod process;
pub mod store;

pub use keychain::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, MockKeychainBackend, OsKeychainBackend,
};
pub use paths::{CLUSTIVO_HOME_ENV, StandardPaths};
pub use process::{
    command_no_window, detect_platform_profile, resolve_login_shell_path, split_kubeconfig_env,
    split_kubeconfig_env_for_mode, std_command_no_window,
};
pub use store::{
    AuditLogEntry, LATEST_SCHEMA_VERSION, LocalStore, SanitizerSuppression, load_config_or_default,
    read_toml_or_default, save_config_atomic, write_toml_atomic,
};
