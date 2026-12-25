//! Krait Tauri 2 application library entry point.

pub mod commands;
pub mod state;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tauri::{Emitter, Manager, WindowEvent};

use crate::commands::{FrozenExitPayload, list_frozen_pids_core};
use crate::state::AppState;

const EVENT_CONFIRM_EXIT_FROZEN: &str = "krait://confirm-exit-frozen";

/// Builds and runs the Krait Tauri 2 desktop application.
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let state = AppState::native()?;
            app.manage(Arc::new(state));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && let Some(state) = window.app_handle().try_state::<Arc<AppState>>()
                && !state.allow_close.load(Ordering::Acquire)
                && let Ok(pids) = list_frozen_pids_core(state.inner())
                && !pids.is_empty()
            {
                api.prevent_close();
                let _ = window.emit(EVENT_CONFIRM_EXIT_FROZEN, FrozenExitPayload { pids });
            }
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
            commands::unfreeze_all_and_quit,
            commands::force_quit_app,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = result {
        eprintln!("fatal: failed to run Krait desktop application: {err}");
        std::process::exit(1);
    }
}
