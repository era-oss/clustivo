//! Layer 2 UI-agnostic async orchestrator (`CoreBackend`, `SafetyGuard`, `RealCoreBackend`,
//! and rich deterministic `MockCoreBackend`).
//!
//! Stage 1 provides full [`SafetyGuard`] enforcement, SQLite redacted audit trail helpers,
//! the modular [`RealCoreBackend`] skeleton, and the complete 3-cluster [`MockCoreBackend`]
//! usable both under `test-support` and in demo/preview mode.

pub mod mock;
pub mod mock_seed;
pub mod real;
mod real_helpers;
pub mod safety;

use async_trait::async_trait;
use clustivo_platform::StandardPaths;
use clustivo_types::{AppConfig, AppError, CoreCommand, CoreEvent, PlatformProfile};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use mock::MockCoreBackend;
pub use mock_seed::{DEV_CLUSTER_ID, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
pub use real::RealCoreBackend;
pub use safety::{ConfirmationLevel, MutationAction, REDACTED_MARKER, SafetyGuard};

/// UI-agnostic async execution contract implemented by [`RealCoreBackend`] and [`MockCoreBackend`].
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
