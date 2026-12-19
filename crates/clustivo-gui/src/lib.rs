//! Layer 3 native GPU Kubernetes Desktop IDE built on `anomalyco/rune` and `rune-kit`.
//!
//! Compiles cleanly both with default `rune-ui` feature and with `--no-default-features`
//! for headless UI state/logic verification. Track E & Track F build out the full shell and views.

use clustivo_types::{AppConfig, ClusterId, PlatformProfile};

/// UI-framework-agnostic application state (compiles even with `--no-default-features`).
#[derive(Clone, Debug)]
pub struct GuiState {
    pub profile: PlatformProfile,
    pub config: AppConfig,
    pub active_cluster: Option<ClusterId>,
    pub status_message: String,
}

impl GuiState {
    #[must_use]
    pub fn new(profile: PlatformProfile, config: AppConfig) -> Self {
        Self {
            profile,
            config,
            active_cluster: None,
            status_message: "Ready".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_state_initializes_without_rune_ui() {
        let state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        assert!(state.active_cluster.is_none());
        assert_eq!(state.status_message, "Ready");
    }
}

#[cfg(feature = "rune-ui")]
pub mod app {
    use std::sync::Arc;

    use clustivo_core::CoreBackend;
    use clustivo_i18n::tr;
    use rune::{App, AppSpec, Cx, El, Titlebar, col, text};
    use rune_kit::Kit;

    use crate::GuiState;

    /// Pure Rune view shell stub (replaced by Track E full 3-pane IDE shell).
    pub fn view_gui(state: &GuiState, cx: &mut Cx<GuiState>) -> El {
        let k = Kit::neutral(cx.system_dark());
        let lang = state.config.language;
        col()
            .key("clustivo-root")
            .w_full()
            .h_full()
            .center()
            .gap(8.0)
            .fill(k.c.bg_base)
            .child(
                text(tr(lang, "app.name"))
                    .font(k.ty.body_medium)
                    .color(k.c.text_base),
            )
            .child(
                text(tr(lang, "app.tagline"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            )
    }

    /// Launches the native Rune desktop application wired to `backend` and `rt_handle`.
    pub fn run_gui_with_handle(
        backend: Arc<dyn CoreBackend>,
        _rt_handle: tokio::runtime::Handle,
    ) -> ! {
        let initial = GuiState::new(backend.profile(), backend.config());
        let mut spec = AppSpec::new(
            "Clustivo",
            (1280.0, 820.0),
            || unreachable!("overridden by App::init"),
            view_gui,
        );
        spec.min_size = Some((960.0, 620.0));

        App::new(spec)
            .app_id("dev.clustivo.app")
            .titlebar(Titlebar::new(38.0))
            .tab_visits_controls(true)
            .init(move || initial.clone())
            .run();
        std::process::exit(0);
    }

    /// Launches deterministic headless preview mode (`--list-scenes`, `--scene`, `--snap`, `--tree`).
    pub fn run_gui_headless_preview() -> ! {
        let mut spec = AppSpec::new(
            "Clustivo",
            (1280.0, 820.0),
            || GuiState::new(Default::default(), Default::default()),
            view_gui,
        );
        spec.min_size = Some((960.0, 620.0));
        spec.scenes = &[("default", |_| {})];

        App::new(spec)
            .app_id("dev.clustivo.app")
            .titlebar(Titlebar::new(38.0))
            .tab_visits_controls(true)
            .run();
        std::process::exit(0);
    }
}
