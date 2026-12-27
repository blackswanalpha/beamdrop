//! Windows notifications for incoming files, shown while BeamDrop's window is
//! in the background. In front, the window already shows the same thing.

use crate::engine::{OfferView, Snapshot, TransferView};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};

/// Shortest time between two offer notifications, so a laptop that keeps
/// sending and withdrawing offers can't flood the screen.
const OFFER_GAP: Duration = Duration::from_secs(10);

/// Something that arrived and is worth interrupting for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    Offer {
        from: String,
        files: usize,
        bytes: u64,
    },
    Received {
        from: String,
        files: usize,
        skipped: usize,
        folder: Option<PathBuf>,
    },
    Failed {
        from: String,
    },
}

/// Compares each snapshot with what was announced before, so every offer and
/// every finished transfer is announced once.
#[derive(Default)]
pub struct Watcher {
    offers: HashSet<String>,
    last_offer: Option<Instant>,
    finished: HashSet<String>,
}

impl Watcher {
    pub fn observe(&mut self, snapshot: &Snapshot, now: Instant) -> Vec<Notice> {
        let mut notices = Vec::new();

        for offer in &snapshot.offers {
            let new = self.offers.insert(offer.id.clone());
            let quiet = self
                .last_offer
                .is_some_and(|last| now.duration_since(last) < OFFER_GAP);
            if new && !quiet {
                self.last_offer = Some(now);
                notices.push(offer_notice(offer));
            }
        }
        self.offers
            .retain(|id| snapshot.offers.iter().any(|offer| offer.id == *id));

        for transfer in &snapshot.transfers {
            if let Some(notice) = finished_notice(transfer) {
                if self.finished.insert(transfer.id.clone()) {
                    notices.push(notice);
                }
            }
        }
        self.finished
            .retain(|id| snapshot.transfers.iter().any(|transfer| transfer.id == *id));

        notices
    }
}

fn offer_notice(offer: &OfferView) -> Notice {
    Notice::Offer {
        from: offer.from_name.clone(),
        files: offer.files_count,
        bytes: offer.total_bytes,
    }
}

fn finished_notice(transfer: &TransferView) -> Option<Notice> {
    if transfer.direction != "receive" {
        return None;
    }
    match transfer.status.as_str() {
        "completed" => Some(Notice::Received {
            from: transfer.peer_name.clone(),
            files: transfer.files_done,
            skipped: transfer.skipped_count,
            folder: transfer.save_path.as_ref().map(PathBuf::from),
        }),
        "failed" => Some(Notice::Failed {
            from: transfer.peer_name.clone(),
        }),
        // Someone on one of the two laptops chose this. It isn't news.
        _ => None,
    }
}

impl Notice {
    fn text(&self) -> (String, String) {
        match self {
            Notice::Offer { from, files, bytes } => (
                format!("{from} wants to send you files"),
                format!(
                    "{}, {}. Open BeamDrop to accept or decline.",
                    count(*files),
                    size(*bytes)
                ),
            ),
            Notice::Received {
                from,
                files,
                skipped,
                ..
            } => (
                match files {
                    0 => format!("The transfer from {from} has finished"),
                    _ => format!("Files from {from} have arrived"),
                },
                match skipped {
                    0 => format!("{} saved.", count(*files)),
                    _ => format!("{} saved, {} left out.", count(*files), count(*skipped)),
                },
            ),
            // The reason can be text from the other laptop. It belongs in the
            // window, not in a message that Windows shows in BeamDrop's name.
            Notice::Failed { from } => (
                format!("Receiving from {from} failed"),
                "Open BeamDrop to see what happened.".to_string(),
            ),
        }
    }
}

fn count(files: usize) -> String {
    match files {
        1 => "1 file".to_string(),
        n => format!("{n} files"),
    }
}

fn size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = "";
    for next in ["KB", "MB", "GB", "TB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if value >= 100.0 {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.1} {unit}")
    }
}

/// Show `notice` unless the user is already looking at the window.
///
/// Works on its own thread: the engine calls this while it holds a lock, and
/// asking for the window's focus waits for the main thread.
pub fn show(app: &AppHandle, notice: Notice) {
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("beamdrop-notify".into())
        .spawn(move || {
            if !in_front(&app) {
                if let Err(message) = toast(&app, notice) {
                    eprintln!("BeamDrop couldn't show a notification: {message}");
                }
            }
        });
}

/// Asks Windows directly: once the page inside has the keyboard, the window
/// itself may no longer count as focused.
#[cfg(windows)]
fn in_front(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .and_then(|window| window.hwnd().ok())
        .is_some_and(|hwnd| crate::platform::is_foreground(hwnd.0.cast()))
}

#[cfg(not(windows))]
fn in_front(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .and_then(|window| window.is_focused().ok())
        .unwrap_or(false)
}

#[cfg(windows)]
fn toast(app: &AppHandle, notice: Notice) -> Result<(), String> {
    use tauri_winrt_notification::{Duration, Toast};

    const OPEN_FOLDER: &str = "open-folder";

    let (title, text) = notice.text();
    let folder = match &notice {
        Notice::Received { folder, .. } => folder.clone(),
        _ => None,
    };
    let duration = match notice {
        // An offer needs an answer, so it stays on screen longer.
        Notice::Offer { .. } => Duration::Long,
        _ => Duration::Short,
    };
    let mut toast = Toast::new(&app_id(app))
        .title(&title)
        .text1(&text)
        .duration(duration);
    if folder.is_some() {
        toast = toast.add_button("Open folder", OPEN_FOLDER);
    }
    let app = app.clone();
    toast
        .on_activated(move |action| {
            match &folder {
                Some(folder) if action.as_deref() == Some(OPEN_FOLDER) => {
                    let _ = crate::open_folder(folder);
                }
                _ => crate::focus_main_window(&app),
            }
            Ok(())
        })
        .show()
        .map_err(|error| error.to_string())
}

/// Windows only shows notifications for an app ID that belongs to a Start menu
/// shortcut. The installer registers BeamDrop's; a copy run straight from the
/// build folder has none, so it borrows PowerShell's.
#[cfg(windows)]
fn app_id(app: &AppHandle) -> String {
    let from_build_folder = std::env::current_exe().is_ok_and(|exe| {
        exe.parent().is_some_and(|dir| {
            dir.ends_with("target/debug") || dir.ends_with("target/release")
        })
    });
    if from_build_folder {
        tauri_winrt_notification::Toast::POWERSHELL_APP_ID.to_string()
    } else {
        app.config().identifier.clone()
    }
}

#[cfg(not(windows))]
fn toast(_app: &AppHandle, _notice: Notice) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::LocalInfo;

    fn snapshot(offers: Vec<OfferView>, transfers: Vec<TransferView>) -> Snapshot {
        Snapshot {
            revision: 1,
            local: LocalInfo {
                version: String::new(),
                id: String::new(),
                name: String::new(),
                platform: String::new(),
                tcp_port: 0,
                discovery_port: 0,
                addresses: Vec::new(),
                direct_address: String::new(),
                download_dir: String::new(),
                check_updates: true,
            },
            peers: Vec::new(),
            offers,
            transfers,
            warning: None,
        }
    }

    fn offer(id: &str) -> OfferView {
        OfferView {
            id: id.into(),
            from_name: "Studio".into(),
            from_address: "10.0.0.2".into(),
            files_count: 3,
            dirs_count: 0,
            total_bytes: 2048,
            files: Vec::new(),
            more_files: 3,
        }
    }

    fn transfer(id: &str, direction: &str, status: &str) -> TransferView {
        TransferView {
            id: id.into(),
            direction: direction.into(),
            peer_name: "Studio".into(),
            status: status.into(),
            total_bytes: 2048,
            bytes_transferred: 2048,
            files_count: 3,
            files_done: 3,
            skipped_count: 0,
            skipped: Vec::new(),
            can_retry: false,
            current_file: None,
            speed_bps: 0.0,
            error: None,
            save_path: Some("C:\\in".into()),
            created_at: 0,
            started_at: None,
            finished_at: None,
        }
    }

    #[test]
    fn each_offer_is_announced_once() {
        let mut watcher = Watcher::default();
        let now = Instant::now();
        let first = snapshot(vec![offer("a")], vec![]);
        assert_eq!(watcher.observe(&first, now).len(), 1);
        assert!(watcher.observe(&first, now + OFFER_GAP).is_empty());
        // One offer replaced by another keeps the count at one but is still news.
        let second = snapshot(vec![offer("b")], vec![]);
        assert_eq!(watcher.observe(&second, now + OFFER_GAP).len(), 1);
    }

    #[test]
    fn a_burst_of_offers_is_announced_once() {
        let mut watcher = Watcher::default();
        let now = Instant::now();
        let shown: usize = (0..50)
            .map(|i| {
                let burst = snapshot(vec![offer(&i.to_string())], vec![]);
                watcher.observe(&burst, now + Duration::from_millis(i)).len()
            })
            .sum();
        assert_eq!(shown, 1);
    }

    #[test]
    fn text_from_the_other_laptop_stays_out_of_failure_notifications() {
        let mut failed = transfer("a", "receive", "failed");
        failed.error = Some("Call this number".into());
        let (_, text) = finished_notice(&failed).unwrap().text();
        assert_eq!(text, "Open BeamDrop to see what happened.");
    }

    #[test]
    fn left_out_files_are_mentioned() {
        let mut done = transfer("a", "receive", "completed");
        done.files_done = 0;
        done.skipped_count = 2;
        let (title, text) = finished_notice(&done).unwrap().text();
        assert_eq!(title, "The transfer from Studio has finished");
        assert_eq!(text, "0 files saved, 2 files left out.");
    }

    #[test]
    fn a_finished_receive_is_announced_once() {
        let mut watcher = Watcher::default();
        let running = snapshot(vec![], vec![transfer("a", "receive", "transferring")]);
        assert!(watcher.observe(&running, Instant::now()).is_empty());
        let done = snapshot(vec![], vec![transfer("a", "receive", "completed")]);
        assert_eq!(
            watcher.observe(&done, Instant::now()),
            [Notice::Received {
                from: "Studio".into(),
                files: 3,
                skipped: 0,
                folder: Some("C:\\in".into()),
            }]
        );
        assert!(watcher.observe(&done, Instant::now()).is_empty());
    }

    #[test]
    fn sent_and_cancelled_transfers_stay_quiet() {
        let mut watcher = Watcher::default();
        let quiet = snapshot(
            vec![],
            vec![
                transfer("a", "send", "completed"),
                transfer("b", "send", "failed"),
                transfer("c", "receive", "cancelled"),
            ],
        );
        assert!(watcher.observe(&quiet, Instant::now()).is_empty());
        let failed = snapshot(vec![], vec![transfer("d", "receive", "failed")]);
        assert_eq!(watcher.observe(&failed, Instant::now()).len(), 1);
    }

    #[test]
    fn sizes_and_counts_read_naturally() {
        assert_eq!(count(1), "1 file");
        assert_eq!(count(0), "0 files");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1536), "1.5 KB");
        assert_eq!(size(250 * 1024 * 1024), "250 MB");
        assert_eq!(size(5 << 40), "5.0 TB");
    }
}
