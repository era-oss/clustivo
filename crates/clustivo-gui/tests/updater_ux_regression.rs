//! Regression and narrow-pane layout tests for F-17 Auto-Updater UX upgrades:
//! - `CopyExternalUpgradeCommand` never copies a bogus `brew` command on non-Homebrew origins
//! - `SetUpdateChannel` triggers a check when `auto_check` is on, and stays silent when off
//! - `ExternallyManaged` Settings card & Update modal render latest version, upgrade command,
//!   and release notes cleanly within narrow `960x620` panes across EN and VI locales.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use clustivo_gui::host::apply_action_local;
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{ActiveView, GuiAction, SettingsSubTab};
use clustivo_gui::view_gui;
use clustivo_types::{
    CoreCommand, InstallOrigin, Language, UpdateChannel, UpdateProgress, UpdateReleaseInfo,
    UpdateStage, UpdateState, UpdateStatusSnapshot,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn updater UX test thread");
    handle.join().expect("updater UX test thread panicked");
}

#[test]
fn copy_external_upgrade_command_uses_origin_and_never_defaults_to_brew() {
    let mut gui = build_mock_preview_state("pulse");
    let mut tx = rune::Tx::default();

    // 1. ExternallyManaged Flatpak -> copies exact flatpak command
    let flatpak_origin = InstallOrigin::LinuxFlatpak {
        app_id: "dev.clustivo.app".to_owned(),
    };
    gui.update_state = UpdateState::ExternallyManaged {
        origin: flatpak_origin.clone(),
        release: None,
    };
    gui.update_status =
        UpdateStatusSnapshot::from_state_and_origin(gui.update_state.clone(), flatpak_origin, None);
    let _ = apply_action_local(&mut gui, &mut tx, GuiAction::CopyExternalUpgradeCommand);
    assert_eq!(
        gui.last_clipboard_text.as_deref(),
        Some("flatpak update dev.clustivo.app")
    );

    // 2. Idle state with externally managed install_origin in snapshot -> uses snapshot origin
    gui.last_clipboard_text = None;
    gui.update_state = UpdateState::Idle;
    gui.update_status.install_origin = InstallOrigin::LinuxDistroPackage {
        manager: "AUR (pacman)".to_owned(),
        package: "clustivo-bin".to_owned(),
        upgrade_command: "paru -Syu clustivo-bin".to_owned(),
    };
    let _ = apply_action_local(&mut gui, &mut tx, GuiAction::CopyExternalUpgradeCommand);
    assert_eq!(
        gui.last_clipboard_text.as_deref(),
        Some("paru -Syu clustivo-bin")
    );

    // 3. StandaloneBinary (no external upgrade command) -> must NOT copy bogus `brew upgrade`
    gui.last_clipboard_text = None;
    gui.update_state = UpdateState::Idle;
    gui.update_status.install_origin = InstallOrigin::StandaloneBinary {
        exe_path: "/home/dev/.local/bin/clustivo".to_owned(),
    };
    let _ = apply_action_local(&mut gui, &mut tx, GuiAction::CopyExternalUpgradeCommand);
    assert!(
        gui.last_clipboard_text.is_none(),
        "StandaloneBinary must not copy a fallback brew command, got {:?}",
        gui.last_clipboard_text
    );
}

#[test]
fn set_update_channel_respects_auto_check_zero_telemetry_posture() {
    let mut gui = build_mock_preview_state("pulse");
    let mut tx = rune::Tx::default();
    gui.config.update_settings.channel = UpdateChannel::Stable;
    gui.config.update_settings.auto_check = true;

    // Switching Stable -> Beta with auto_check=true saves settings and triggers a non-forced check
    let cmds = apply_action_local(
        &mut gui,
        &mut tx,
        GuiAction::SetUpdateChannel(UpdateChannel::Beta),
    );
    assert!(
        cmds.iter()
            .any(|(_, _, c)| matches!(c, CoreCommand::SetUpdateSettings { .. }))
    );
    assert!(
        cmds.iter()
            .any(|(_, _, c)| matches!(c, CoreCommand::CheckForUpdates { force: false })),
        "switching channel with auto_check=true should check the newly selected channel"
    );

    // Switching Beta -> Stable with auto_check=false MUST NOT trigger any network CheckForUpdates
    gui.config.update_settings.auto_check = false;
    let cmds_silent = apply_action_local(
        &mut gui,
        &mut tx,
        GuiAction::SetUpdateChannel(UpdateChannel::Stable),
    );
    assert!(
        cmds_silent
            .iter()
            .any(|(_, _, c)| matches!(c, CoreCommand::SetUpdateSettings { .. }))
    );
    assert!(
        !cmds_silent
            .iter()
            .any(|(_, _, c)| matches!(c, CoreCommand::CheckForUpdates { .. })),
        "switching channel with auto_check=false must never phone home"
    );
}

fn build_externally_managed_gui(lang: Language, modal_open: bool) -> clustivo_gui::GuiState {
    let mut gui = build_mock_preview_state("settings");
    gui.config.language = lang;
    gui.active_view = ActiveView::Settings;
    gui.settings_sub_tab = SettingsSubTab::Updates;
    gui.update_modal_open = modal_open;

    let origin = InstallOrigin::LinuxDistroPackage {
        manager: "AUR (pacman)".to_owned(),
        package: "clustivo-bin".to_owned(),
        upgrade_command: "paru -Syu clustivo-bin".to_owned(),
    };
    let release = UpdateReleaseInfo {
        current_version: "0.2.0".to_owned(),
        latest_version: "0.3.0".to_owned(),
        update_available: true,
        channel: UpdateChannel::Stable,
        release_url: "https://github.com/era-oss/clustivo/releases/tag/v0.3.0".to_owned(),
        notes_excerpt: Some("## What's New\n- Improved auto-updater reliability".to_owned()),
        ..UpdateReleaseInfo::default()
    };
    gui.update_state = UpdateState::ExternallyManaged {
        origin: origin.clone(),
        release: Some(Box::new(release)),
    };
    gui.update_status =
        UpdateStatusSnapshot::from_state_and_origin(gui.update_state.clone(), origin, None);
    gui
}

#[test]
fn externally_managed_settings_and_modal_render_cleanly_at_narrow_viewport() {
    run_on_large_stack(|| {
        let viewport = (960.0_f32, 620.0_f32);
        for lang in [Language::En, Language::Vi] {
            // 1. Settings Updates card renders copyable command row & latest version cleanly
            let gui = build_externally_managed_gui(lang, false);
            let mut rt = Runtime::new(gui, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let elements = rt.elements();
            let cmd_row = elements
                .iter()
                .find(|e| e.key.as_deref() == Some("settings-update-external-cmd-row"))
                .expect("expected settings-update-external-cmd-row in Settings");
            assert!(
                cmd_row.rect[2] > 0.0 && cmd_row.rect[0] + cmd_row.rect[2] <= viewport.0 + 2.0,
                "settings external cmd row overflowed 960px width: {:?}",
                cmd_row.rect
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.text.as_deref().is_some_and(|t| t.contains("v0.3.0"))),
                "expected latest version v0.3.0 to appear in Settings for ExternallyManaged"
            );

            // 2. Open Update modal in ExternallyManaged state -> shows modal + command + release notes
            let modal_gui = build_externally_managed_gui(lang, true);
            let mut rt_modal = Runtime::new(modal_gui, view_gui, viewport, Env::new(true, 1.0));
            rt_modal.frame(0.0);
            rt_modal.settle_all();
            rt_modal.frame(0.0);
            let modal_els = rt_modal.elements();
            let modal = modal_els
                .iter()
                .find(|e| e.key.as_deref() == Some("auto-update-modal"))
                .expect("expected auto-update-modal");
            assert!(
                modal.rect[0] >= -2.0
                    && modal.rect[1] >= -2.0
                    && modal.rect[0] + modal.rect[2] <= viewport.0 + 2.0
                    && modal.rect[1] + modal.rect[3] <= viewport.1 + 2.0,
                "update modal overflowed narrow viewport: {:?}",
                modal.rect
            );
            assert!(
                modal_els
                    .iter()
                    .any(|e| e.text.as_deref().is_some_and(|t| t.contains("paru -Syu"))),
                "expected guided upgrade command inside update modal"
            );
            let notes_box = modal_els
                .iter()
                .find(|e| e.key.as_deref() == Some("update-external-release-notes"))
                .expect("expected sanitized release notes container inside ExternallyManaged update modal");
            assert!(
                notes_box.rect[2] > 0.0
                    && notes_box.rect[3] > 0.0
                    && notes_box.rect[0] + notes_box.rect[2] <= viewport.0 + 2.0,
                "release notes container degenerate or overflowing: {:?}",
                notes_box.rect
            );
        }
    });
}

#[test]
fn update_modal_staged_ready_and_finalizing_render_localized_controls() {
    run_on_large_stack(|| {
        let viewport = (960.0_f32, 620.0_f32);
        let mut gui = build_mock_preview_state("pulse");
        gui.config.language = Language::Vi;
        gui.update_modal_open = true;
        gui.update_state = UpdateState::Verifying {
            detail: "Writing atomic update handoff manifest".to_owned(),
        };
        gui.update_progress = Some(UpdateProgress::stage(
            UpdateStage::Finalizing,
            "Writing atomic update handoff manifest",
        ));

        let mut rt = Runtime::new(gui, view_gui, viewport, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("update-modal-cancel-verify-btn")),
            "expected verify cancel button element"
        );

        // Armed restart confirmation uses localized VI label (never hardcoded English)
        let mut gui2 = build_mock_preview_state("pulse");
        gui2.config.language = Language::Vi;
        gui2.update_modal_open = true;
        gui2.update_state = UpdateState::StagedReady {
            target_version: "0.3.0".to_owned(),
            handoff_path: "/tmp/update_handoff.json".to_owned(),
            sha256_verified: "a".repeat(64),
            restart_required: true,
        };
        gui2.update_restart_confirm_armed = true;
        let mut rt2 = Runtime::new(gui2, view_gui, viewport, Env::new(true, 1.0));
        rt2.frame(0.0);
        rt2.settle_all();
        rt2.frame(0.0);
        let els = rt2.elements();
        assert!(
            els.iter()
                .any(|e| e.key.as_deref() == Some("update-modal-confirm-restart-btn")),
            "expected confirm restart button"
        );
        assert!(
            !els.iter()
                .any(|e| e.text.as_deref() == Some("Confirm Restart Anyway")),
            "VI locale must not render hardcoded English `Confirm Restart Anyway`"
        );
    });
}
