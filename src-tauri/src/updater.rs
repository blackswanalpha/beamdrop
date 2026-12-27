//! Over-the-air updates: finds a newer signed release on GitHub, downloads it
//! and starts its installer. Nothing is installed until the user asks for it.

use crate::AppState;
use serde::Serialize;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

const EVENT: &str = "beamdrop-update";
/// Lets the window open and the network come up before the first check.
const FIRST_CHECK: Duration = Duration::from_secs(8);
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest silence during a check or download. A slow download may take longer
/// in total as long as data keeps coming.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

const BUSY_TRANSFER: &str =
    "Finish or cancel the current transfer first. The update restarts BeamDrop.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Installing,
}

/// What the window shows about updates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateView {
    pub revision: u64,
    pub status: Status,
    /// The newer version, once one was found.
    pub version: Option<String>,
    pub percent: Option<u8>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct Updates {
    view: Mutex<UpdateView>,
    found: Mutex<Option<Update>>,
    /// The verified installer of a version, kept when a transfer got in the way.
    package: Mutex<Option<(String, Vec<u8>)>>,
    /// One check or installation at a time.
    working: tokio::sync::Mutex<()>,
}

impl Updates {
    fn view(&self) -> MutexGuard<'_, UpdateView> {
        self.view.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn found(&self) -> MutexGuard<'_, Option<Update>> {
        self.found.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn package(&self) -> MutexGuard<'_, Option<(String, Vec<u8>)>> {
        self.package.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_installing(&self) -> bool {
        matches!(
            self.view().status,
            Status::Downloading | Status::Installing
        )
    }

    /// Change the view and tell the window, in one step so events stay in order.
    fn set(&self, app: &AppHandle, change: impl FnOnce(&mut UpdateView)) {
        let mut view = self.view();
        change(&mut view);
        view.revision += 1;
        let _ = app.emit(EVENT, view.clone());
    }

    pub fn current(&self) -> UpdateView {
        self.view().clone()
    }
}

/// Look for a newer release. A check nobody asked for keeps quiet about
/// problems: being offline is normal for an app that only needs the local network.
pub async fn check(app: &AppHandle, asked: bool) {
    let updates = app.state::<Updates>();
    let checking = |view: &mut UpdateView| {
        view.status = Status::Checking;
        view.error = None;
    };
    let _working = if asked {
        if updates.is_installing() {
            return;
        }
        // A background check may be running. Show the request right away, wait
        // for that check, then answer with a check of our own.
        updates.set(app, checking);
        updates.working.lock().await
    } else {
        match updates.working.try_lock() {
            Ok(working) => working,
            Err(_) => return,
        }
    };
    if asked {
        updates.set(app, checking);
    }
    match find(app).await {
        Ok(found) => {
            let version = found.as_ref().map(|update| update.version.clone());
            *updates.found() = found;
            updates.set(app, |view| {
                view.status = if version.is_some() {
                    Status::Available
                } else {
                    Status::UpToDate
                };
                view.version = version;
                view.error = None;
            });
        }
        Err(message) if asked => {
            // An update found earlier can still be installed.
            let known = updates.found().is_some();
            updates.set(app, |view| {
                view.status = if known { Status::Available } else { Status::Idle };
                view.error = Some(message);
            });
        }
        Err(_) => {}
    }
}

async fn find(app: &AppHandle) -> Result<Option<Update>, String> {
    if !is_set_up(app) {
        return Err("This copy of BeamDrop was built without update signing, so it can't update itself.".into());
    }
    let updater = app
        .updater_builder()
        .configure_client(|client| {
            client
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(STALL_TIMEOUT)
        })
        .build()
        .map_err(|error| format!("Updates aren't available: {error}"))?;
    updater
        .check()
        .await
        .map_err(|error| format!("Couldn't check for updates. Check your internet connection, or try again later. ({error})"))
}

/// Updates are verified against the public key in `tauri.conf.json`.
fn is_set_up(app: &AppHandle) -> bool {
    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|updater| updater.get("pubkey"))
        .and_then(|key| key.as_str())
        .is_some_and(|key| !key.trim().is_empty())
}

/// Download the update that was found and hand over to its installer, which
/// closes BeamDrop and opens the new version.
pub async fn install(app: &AppHandle) -> Result<(), String> {
    let updates = app.state::<Updates>();
    if updates.is_installing() {
        return Err("BeamDrop is already installing the update.".into());
    }
    // Waits for a background check, which ends by itself within seconds.
    let _working = updates.working.lock().await;
    let update = updates
        .found()
        .clone()
        .ok_or("There is no update to install.")?;
    if is_transferring(app) {
        return Err(BUSY_TRANSFER.into());
    }
    updates.set(app, |view| {
        view.status = Status::Downloading;
        view.percent = Some(0);
        view.error = None;
    });

    let result = download_and_install(app, &updates, &update).await;
    // Only reached when the installer didn't take over.
    updates.set(app, |view| {
        view.status = Status::Available;
        view.percent = None;
        // Being busy passes by itself, so it isn't kept as an error.
        view.error = result
            .as_ref()
            .err()
            .filter(|message| *message != BUSY_TRANSFER)
            .cloned();
    });
    result
}

async fn download_and_install(
    app: &AppHandle,
    updates: &Updates,
    update: &Update,
) -> Result<(), String> {
    let kept = updates
        .package()
        .take()
        .filter(|(version, _)| *version == update.version);
    let installer = match kept {
        Some((_, installer)) => installer,
        None => download(app, updates, update).await?,
    };

    // The download took a while: someone may have started a transfer meanwhile.
    if is_transferring(app) {
        *updates.package() = Some((update.version.clone(), installer));
        return Err(BUSY_TRANSFER.into());
    }
    updates.set(app, |view| {
        view.status = Status::Installing;
        view.percent = None;
    });
    update.install(installer).map_err(|error| {
        // The updater hides the window before it starts the installer.
        crate::focus_main_window(app);
        format!("The update couldn't be installed. ({error})")
    })?;
    // On Windows the line above ends the process. Elsewhere the files are replaced.
    app.restart();
}

/// Fetch the installer. The updater checks its signature before returning it.
async fn download(app: &AppHandle, updates: &Updates, update: &Update) -> Result<Vec<u8>, String> {
    let mut received = 0u64;
    let mut shown = 0u8;
    update
        .download(
            |chunk, total| {
                received += chunk as u64;
                let now = percent(received, total);
                if now != shown {
                    shown = now;
                    updates.set(app, |view| view.percent = Some(now));
                }
            },
            || {},
        )
        .await
        .map_err(|error| format!("The update couldn't be downloaded. ({error})"))
}

fn percent(received: u64, total: Option<u64>) -> u8 {
    match total {
        Some(total) if total > 0 => (received.saturating_mul(100) / total).min(100) as u8,
        _ => 0,
    }
}

fn is_transferring(app: &AppHandle) -> bool {
    app.try_state::<AppState>()
        .is_some_and(|state| state.engine.is_busy())
}

/// Check shortly after the start and then a few times a day, unless the user
/// turned that off.
pub fn start(app: &AppHandle) {
    // `tauri dev` runs the version being worked on; replacing it makes no sense.
    if tauri::is_dev() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            let wanted = app
                .try_state::<AppState>()
                .is_some_and(|state| state.engine.check_updates());
            if wanted {
                check(&app, false).await;
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_stays_in_range() {
        assert_eq!(percent(0, Some(200)), 0);
        assert_eq!(percent(50, Some(200)), 25);
        assert_eq!(percent(300, Some(200)), 100);
        assert_eq!(percent(300, Some(0)), 0);
        assert_eq!(percent(300, None), 0);
    }
}
