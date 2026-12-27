//! BeamDrop desktop shell: wires the networking engine to Tauri commands and
//! forwards state snapshots to the web UI as `beamdrop-state` events.

pub mod config;
pub mod crypto;
pub mod discovery;
pub mod engine;
pub mod platform;
pub mod protocol;

use engine::{Engine, EngineOptions, Snapshot};
use std::sync::atomic::{AtomicUsize, Ordering};
use tauri::{Emitter, Manager, State, UserAttentionType, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

struct AppState {
    engine: Engine,
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    Ok(state.engine.snapshot())
}

// Commands are `async` so Tauri runs them on its Tokio runtime. The engine
// spawns transfer tasks, which needs an active Tokio runtime context.

#[tauri::command]
async fn send_files(
    state: State<'_, AppState>,
    peer_id: String,
    paths: Vec<String>,
) -> Result<Snapshot, String> {
    state.engine.send_files(&peer_id, paths)
}

#[tauri::command]
async fn respond_offer(
    state: State<'_, AppState>,
    offer_id: String,
    accept: bool,
) -> Result<Snapshot, String> {
    state.engine.respond_offer(&offer_id, accept)
}

#[tauri::command]
async fn cancel_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<Snapshot, String> {
    state.engine.cancel_transfer(&transfer_id)
}

#[tauri::command]
async fn retry_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<Snapshot, String> {
    state.engine.retry_transfer(&transfer_id)
}

#[tauri::command]
async fn add_manual_peer(state: State<'_, AppState>, address: String) -> Result<Snapshot, String> {
    state.engine.add_manual_peer(&address)
}

#[tauri::command]
async fn remove_manual_peer(
    state: State<'_, AppState>,
    peer_id: String,
) -> Result<Snapshot, String> {
    state.engine.remove_manual_peer(&peer_id)
}

#[tauri::command]
async fn clear_finished(state: State<'_, AppState>) -> Result<Snapshot, String> {
    state.engine.clear_finished()
}

#[tauri::command]
async fn dismiss_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<Snapshot, String> {
    state.engine.dismiss_transfer(&transfer_id)
}

#[tauri::command]
async fn update_name(state: State<'_, AppState>, name: String) -> Result<Snapshot, String> {
    state.engine.update_name(&name)
}

#[tauri::command]
async fn set_download_dir(state: State<'_, AppState>, path: String) -> Result<Snapshot, String> {
    state.engine.set_download_dir(&path)
}

/// Open a received transfer's folder in the system file manager.
#[tauri::command]
fn open_path(path: String) -> Result<(), String> {
    let target = std::path::PathBuf::from(&path);
    if !target.exists() {
        return Err("That folder no longer exists.".to_string());
    }

    #[cfg(target_os = "windows")]
    let mut command = {
        let mut cmd = std::process::Command::new("explorer.exe");
        cmd.arg(&target);
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut cmd = std::process::Command::new("open");
        cmd.arg(&target);
        cmd
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(&target);
        cmd
    };

    command
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Couldn't open the folder: {error}"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // Must be the first plugin. A second launch brings the open window to
        // the front: two copies would compete for the same network ports.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(|window, event| {
            let WindowEvent::CloseRequested { api, .. } = event else {
                return;
            };
            let app = window.app_handle();
            let busy = app
                .try_state::<AppState>()
                .is_some_and(|state| state.engine.has_active_transfers());
            if !busy {
                return;
            }
            api.prevent_close();
            let handle = app.clone();
            app.dialog()
                .message("A transfer is still running. If you quit now it will stop before every file has arrived.")
                .title("Quit BeamDrop?")
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::OkCancelCustom(
                    "Quit".to_string(),
                    "Keep transferring".to_string(),
                ))
                .show(move |quit| {
                    if quit {
                        handle.exit(0);
                    }
                });
        })
        .setup(|app| {
            let handle = app.handle().clone();
            let pending_offers = AtomicUsize::new(0);
            let options = EngineOptions {
                settings: config::load_settings(),
                settings_path: config::settings_path(),
                tcp_port: protocol::TRANSFER_PORT,
                ..Default::default()
            };
            let engine = tauri::async_runtime::block_on(Engine::start(
                options,
                Box::new(move |snapshot| {
                    // Flash the taskbar button when someone new wants to send.
                    let offers = snapshot.offers.len();
                    if offers > pending_offers.swap(offers, Ordering::Relaxed) {
                        if let Some(window) = handle.get_webview_window("main") {
                            let _ = window
                                .request_user_attention(Some(UserAttentionType::Informational));
                        }
                    }
                    // The frontend listens for this event and re-renders.
                    let _ = handle.emit("beamdrop-state", snapshot);
                }),
            ))
            .map_err(|message| -> Box<dyn std::error::Error> { message.into() })?;
            app.manage(AppState { engine });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            send_files,
            respond_offer,
            cancel_transfer,
            retry_transfer,
            add_manual_peer,
            remove_manual_peer,
            clear_finished,
            dismiss_transfer,
            update_name,
            set_download_dir,
            open_path
        ])
        .run(tauri::generate_context!())
        .expect("error while running BeamDrop");
}
