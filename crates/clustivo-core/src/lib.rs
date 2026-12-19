//! Layer 2 UI-agnostic async orchestrator (`CoreBackend`, `SafetyGuard`, `RealCoreBackend`,
//! and deterministic `MockCoreBackend`).
//!
//! Track D populates the full multi-cluster `MockCoreBackend` (Stage 1) and wires all Layer 1
//! engines into `RealCoreBackend` (Stage 2).

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use clustivo_k8s::{ClusterPool, KubeconfigCatalog};
use clustivo_platform::{
    KeychainBackend, LocalStore, OsKeychainBackend, StandardPaths, detect_platform_profile,
    load_config_or_default, save_config_atomic,
};
use clustivo_terminal::{LogEngine, TerminalManager};
use clustivo_types::{AppConfig, AppError, CoreCommand, CoreEvent, PlatformProfile};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// UI-agnostic async execution contract implemented by [`RealCoreBackend`] and `MockCoreBackend`.
#[async_trait]
pub trait CoreBackend: Send + Sync {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError>;

    fn profile(&self) -> PlatformProfile;
    fn config(&self) -> AppConfig;
    fn paths(&self) -> StandardPaths;
}

/// Centralized mutation safety gate enforcing global/per-cluster Read-Only locks and
/// Production delete/finalize name-confirmation rules.
#[derive(Debug, Default)]
pub struct SafetyGuard;

impl SafetyGuard {
    /// Validates `cmd` against `config` before any cluster mutation may execute.
    pub fn check_command(cmd: &CoreCommand, config: &AppConfig) -> Result<(), AppError> {
        if !cmd.is_cluster_mutation() {
            return Ok(());
        }
        if let Some(cid) = cmd.target_cluster_id() {
            if config.is_cluster_read_only(cid) {
                return Err(AppError::read_only_blocked(format!(
                    "mutation blocked: cluster `{cid}` is in read-only mode"
                )));
            }
            if config.is_cluster_production(cid) {
                match cmd {
                    CoreCommand::DeleteResource {
                        key,
                        confirmation_name,
                        ..
                    }
                    | CoreCommand::ForceFinalize {
                        key,
                        confirmation_name,
                    } if confirmation_name.as_deref() != Some(key.name.as_str()) => {
                        return Err(AppError::confirmation_required(format!(
                            "type `{}` to confirm destructive action in Production cluster `{cid}`",
                            key.name
                        )));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// Live backend composing Layer 1 engines (`clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`,
/// `clustivo-terminal`) with `LocalStore` and `KeychainBackend`.
pub struct RealCoreBackend {
    paths: StandardPaths,
    profile: PlatformProfile,
    config: RwLock<AppConfig>,
    catalog: KubeconfigCatalog,
    pool: ClusterPool,
    store: Arc<LocalStore>,
    keychain: Arc<dyn KeychainBackend>,
    terminals: TerminalManager,
    logs: LogEngine,
}

impl RealCoreBackend {
    pub fn new() -> Result<Self, AppError> {
        let paths = StandardPaths::resolve()?;
        Self::new_with_paths(paths, Arc::new(OsKeychainBackend))
    }

    pub fn new_with_paths(
        paths: StandardPaths,
        keychain: Arc<dyn KeychainBackend>,
    ) -> Result<Self, AppError> {
        let config = load_config_or_default(&paths)?;
        let store = Arc::new(LocalStore::open(&paths)?);
        let profile = detect_platform_profile();
        Ok(Self {
            paths,
            profile,
            config: RwLock::new(config),
            catalog: KubeconfigCatalog::new(),
            pool: ClusterPool::new(),
            store,
            keychain,
            terminals: TerminalManager::new(),
            logs: LogEngine::new(),
        })
    }

    #[must_use]
    pub fn store(&self) -> &Arc<LocalStore> {
        &self.store
    }

    #[must_use]
    pub fn keychain(&self) -> &Arc<dyn KeychainBackend> {
        &self.keychain
    }

    #[must_use]
    pub fn pool(&self) -> &ClusterPool {
        &self.pool
    }

    #[must_use]
    pub fn terminals(&self) -> &TerminalManager {
        &self.terminals
    }

    #[must_use]
    pub fn logs(&self) -> &LogEngine {
        &self.logs
    }
}

#[async_trait]
impl CoreBackend for RealCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let current_cfg = self.config();
        SafetyGuard::check_command(&cmd, &current_cfg)?;

        match cmd {
            CoreCommand::ReloadKubeconfigs => {
                let entries = self.catalog.load_entries()?;
                drop(events.send(CoreEvent::CatalogUpdated(entries)).await);
                Ok(())
            }
            CoreCommand::SaveConfig(next_cfg) => {
                save_config_atomic(&self.paths, &next_cfg)?;
                if let Ok(mut guard) = self.config.write() {
                    *guard = next_cfg;
                }
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "save_config".to_owned(),
                            summary: "Configuration saved".to_owned(),
                        })
                        .await,
                );
                Ok(())
            }
            other => {
                let err = AppError::unsupported(format!(
                    "RealCoreBackend command `{other:?}` pending Track D Stage 2 wiring"
                ));
                drop(events.send(CoreEvent::Error(err.clone())).await);
                Err(err)
            }
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> AppConfig {
        self.config
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }
}

/// Deterministic offline [`CoreBackend`] for headless GUI tests, layout audits, and previews.
#[cfg(any(test, feature = "test-support"))]
pub struct MockCoreBackend {
    paths: StandardPaths,
    profile: PlatformProfile,
    config: RwLock<AppConfig>,
}

#[cfg(any(test, feature = "test-support"))]
impl MockCoreBackend {
    #[must_use]
    pub fn new() -> Self {
        Self {
            paths: StandardPaths::for_home(std::env::temp_dir().join("clustivo-mock")),
            profile: PlatformProfile {
                os: clustivo_types::OsKind::Linux,
                arch: std::env::consts::ARCH.to_owned(),
                hostname: "clustivo-mock".to_owned(),
                has_helm_cli: true,
                has_kubectl_cli: true,
            },
            config: RwLock::new(AppConfig::default()),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for MockCoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
#[async_trait]
impl CoreBackend for MockCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let current_cfg = self.config();
        SafetyGuard::check_command(&cmd, &current_cfg)?;

        match cmd {
            CoreCommand::ReloadKubeconfigs => {
                drop(events.send(CoreEvent::CatalogUpdated(Vec::new())).await);
                Ok(())
            }
            CoreCommand::SaveConfig(next) => {
                if let Ok(mut guard) = self.config.write() {
                    *guard = next;
                }
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "save_config".to_owned(),
                            summary: "Mock configuration saved".to_owned(),
                        })
                        .await,
                );
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> AppConfig {
        self.config
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }
}

#[cfg(test)]
mod tests {
    use clustivo_types::{
        ClusterEnvironment, ClusterId, ClusterUserSettings, ErrorKind, ObjectKey, ResourceKindRef,
        ResourceUid,
    };

    use super::*;

    #[test]
    fn safety_guard_enforces_read_only_and_prod_confirmation() {
        let cid = ClusterId::from("prod-us");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout".to_owned(),
            uid: ResourceUid::from("uid-1"),
        };

        let mut cfg = AppConfig::default();
        cfg.cluster_overrides.insert(
            cid.clone(),
            ClusterUserSettings {
                environment: ClusterEnvironment::Production,
                read_only: true,
                ..ClusterUserSettings::default()
            },
        );

        let del = CoreCommand::DeleteResource {
            key: key.clone(),
            force: false,
            confirmation_name: None,
        };
        assert_eq!(
            SafetyGuard::check_command(&del, &cfg).unwrap_err().kind,
            ErrorKind::ReadOnlyBlocked
        );

        cfg.cluster_overrides.get_mut(&cid).unwrap().read_only = false;
        assert_eq!(
            SafetyGuard::check_command(&del, &cfg).unwrap_err().kind,
            ErrorKind::ConfirmationRequired
        );

        let confirmed = CoreCommand::DeleteResource {
            key,
            force: false,
            confirmation_name: Some("checkout".to_owned()),
        };
        assert!(SafetyGuard::check_command(&confirmed, &cfg).is_ok());
    }
}
