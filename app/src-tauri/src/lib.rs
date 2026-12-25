//! Krait Tauri 2 application library entry point.

pub mod commands;
pub mod state;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tauri::{Emitter, Manager, RunEvent, WindowEvent};

use crate::commands::{
    EVENT_GUARD_ALERT, EVENT_PRIVACY_ALERT, FrozenExitPayload, list_frozen_pids_core,
    start_download_usb_guard, sync_privacy_watchers,
};
use crate::state::AppState;

const EVENT_CONFIRM_EXIT_FROZEN: &str = "krait://confirm-exit-frozen";

/// Builds and runs the Krait Tauri 2 desktop application.
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let state = Arc::new(AppState::native()?);
            state.mark_guard_managed();
            if let Ok(settings) = state
                .store
                .lock()
                .map_err(|_| ())
                .and_then(|s| s.load_security_settings().map_err(|_| ()))
                && settings.download_usb_guard_enabled
            {
                let handle = app.handle().clone();
                if let Err(err) = start_download_usb_guard(&state, move |verdict| {
                    let _ = handle.emit(EVENT_GUARD_ALERT, verdict);
                }) {
                    eprintln!(
                        "warning: failed to start Download & USB Guard: {}",
                        err.message.key
                    );
                }
            }
            if let Ok(privacy_settings) = state
                .store
                .lock()
                .map_err(|_| ())
                .and_then(|s| s.load_privacy_settings().map_err(|_| ()))
                && (privacy_settings.clipper_guard_enabled
                    || (privacy_settings.sensitive_folder_watch_enabled
                        && !privacy_settings.watched_folders.is_empty()))
            {
                let handle = app.handle().clone();
                if let Err(err) = sync_privacy_watchers(&state, &privacy_settings, move |event| {
                    let _ = handle.emit(EVENT_PRIVACY_ALERT, event);
                }) {
                    eprintln!(
                        "warning: failed to start opt-in Privacy Watchers: {}",
                        err.message.key
                    );
                }
            }
            app.manage(state);
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                if let Some(state) = window.app_handle().try_state::<Arc<AppState>>() {
                    if !state.allow_close.load(Ordering::Acquire)
                        && let Ok(pids) = list_frozen_pids_core(state.inner())
                        && !pids.is_empty()
                    {
                        api.prevent_close();
                        let _ = window.emit(EVENT_CONFIRM_EXIT_FROZEN, FrozenExitPayload { pids });
                        return;
                    }
                    // Signal non-blockingly on the UI thread; joining happens off CloseRequested in RunEvent::Exit.
                    state.signal_guard_stop();
                    state.signal_privacy_watchers_stop();
                }
            }
            WindowEvent::Destroyed => {
                if let Some(state) = window.app_handle().try_state::<Arc<AppState>>() {
                    state.signal_guard_stop();
                    state.signal_privacy_watchers_stop();
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_overview_summary,
            commands::preview_safe_caches,
            commands::apply_safe_caches,
            commands::start_disk_scan,
            commands::cancel_disk_scan,
            commands::start_duplicate_scan,
            commands::cancel_duplicate_scan,
            commands::execute_user_file_cleanup,
            commands::sample_processes,
            commands::control_process,
            commands::list_frozen_pids,
            commands::unfreeze_all_processes,
            commands::reveal_path,
            commands::list_startup_entries,
            commands::toggle_startup_entry,
            commands::get_hardware_health,
            commands::get_macos_fda_status,
            commands::open_macos_fda_settings,
            commands::get_settings,
            commands::save_settings,
            commands::list_exclusions,
            commands::add_exclusion,
            commands::remove_exclusion,
            commands::list_cleanup_history,
            commands::get_app_data_info,
            commands::start_security_scan,
            commands::cancel_security_scan,
            commands::scan_processes_deep,
            commands::quarantine_threat,
            commands::list_quarantine,
            commands::restore_quarantine,
            commands::delete_quarantine,
            commands::list_allowlist,
            commands::add_allowlist_entry,
            commands::remove_allowlist_entry,
            commands::get_rule_db_status,
            commands::apply_signed_db_bundle,
            commands::get_security_settings,
            commands::save_security_settings,
            commands::set_virustotal_api_key,
            commands::lookup_cloud_hash,
            commands::set_download_usb_guard,
            commands::unfreeze_all_and_quit,
            commands::force_quit_app,
            commands::get_daemon_status,
            commands::set_daemon_mode,
            commands::uninstall_daemon_service,
            commands::get_guard_settings,
            commands::save_guard_settings,
            commands::set_smart_profile,
            commands::get_performance_timeline,
            commands::list_idle_trap_findings,
            commands::audit_system_tampering,
            commands::repair_tampering_finding,
            commands::preview_atomic_remediation,
            commands::execute_atomic_remediation,
            commands::list_network_connections,
            commands::audit_network_config,
            commands::list_media_usage,
            commands::get_privacy_settings,
            commands::save_privacy_settings,
            commands::list_privacy_alerts,
            commands::scan_orphaned_leftovers,
            commands::inspect_app_footprint,
            commands::clean_leftover_items,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(err) => {
            eprintln!("fatal: failed to build Krait desktop application: {err}");
            std::process::exit(1);
        }
    };

    app.run(|handle, event| {
        if matches!(event, RunEvent::Exit)
            && let Some(state) = handle.try_state::<Arc<AppState>>()
        {
            state.stop_guard();
            state.stop_privacy_watchers();
        }
    });
}
