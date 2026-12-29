//! Incoming transfers: accept an encrypted connection, present the offer to the
//! user, then receive, verify, and save the files.

use super::wire::*;
use super::*;
use crate::crypto::{SecureChannel, SecurityError};
use crate::protocol::*;
use std::io::{ErrorKind, Write};
use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, OwnedSemaphorePermit};
use tokio_util::sync::CancellationToken;

const OFFER_PREVIEW_FILES: usize = 50;
/// Every file list may use this much memory. More comes out of `MAX_OFFER_MEMORY`.
const FREE_OFFER_BYTES: usize = 1024 * 1024;
/// Start of the name of a transfer's temporary folder. A random ID follows.
const TMP_PREFIX: &str = ".beamdrop-";

pub(super) async fn handle_incoming(inner: Arc<Inner>, stream: TcpStream, peer_addr: SocketAddr) {
    let _ = stream.set_nodelay(true);
    detect_dead_peer(&stream);
    let (key, local_name, local_platform) = {
        let local = inner.local_read();
        (local.key.clone(), local.name.clone(), local.platform.clone())
    };
    let mut channel = match SecureChannel::responder(stream, &key, HANDSHAKE_TIMEOUT).await {
        Ok(channel) => channel,
        // Not a BeamDrop peer (or it gave up before finishing). Nothing to show.
        Err(_) => return,
    };
    let from_address = peer_addr.ip().to_string();

    // --- Hello exchange -------------------------------------------------------
    let hello = ServerHello {
        version: PROTOCOL_VERSION,
        name: local_name,
        platform: local_platform,
    };
    if send_json_frame_timeout(&mut channel, FRAME_SERVER_HELLO, &hello, Duration::from_secs(10))
        .await
        .is_err()
    {
        return;
    }
    let (kind, payload) = match recv_frame_timeout(&mut channel, HELLO_TIMEOUT).await {
        Ok(frame) => frame,
        Err(_) => return,
    };
    let remote_hello: ServerHello = match kind {
        FRAME_SERVER_HELLO => match decode_json(kind, &payload) {
            Ok(hello) => hello,
            Err(message) => {
                send_error_best_effort(&mut channel, &message).await;
                return;
            }
        },
        FRAME_ERROR => return,
        _ => {
            send_error_best_effort(&mut channel, "Expected a BeamDrop greeting.").await;
            return;
        }
    };
    if remote_hello.version != PROTOCOL_VERSION {
        send_error_best_effort(
            &mut channel,
            "This device uses a different version of BeamDrop. Install the same version on both devices and try again.",
        )
        .await;
        return;
    }

    // --- Offer (may span several frames) ---------------------------------------
    let mut offer_bytes: Vec<u8> = Vec::new();
    // Held until the transfer is over, because the parsed list stays in memory.
    let mut memory: Option<OwnedSemaphorePermit> = None;
    loop {
        let (kind, payload) = match recv_frame_timeout(&mut channel, OFFER_FRAME_TIMEOUT).await {
            Ok(frame) => frame,
            Err(SecurityError::Timeout) => {
                send_error_best_effort(&mut channel, "Timed out while receiving the file list.").await;
                return;
            }
            Err(_) => return,
        };
        match kind {
            FRAME_OFFER_CHUNK => {
                let Some((&last, chunk)) = payload.split_first() else {
                    send_error_best_effort(&mut channel, "Received an invalid file list.").await;
                    return;
                };
                if offer_bytes.len() + chunk.len() > MAX_MANIFEST_BYTES {
                    send_error_best_effort(
                        &mut channel,
                        "The file list for this transfer is too large for BeamDrop to accept.",
                    )
                    .await;
                    return;
                }
                offer_bytes.extend_from_slice(chunk);
                if offer_bytes.len() > FREE_OFFER_BYTES {
                    match inner.offer_memory.clone().try_acquire_many_owned(chunk.len() as u32) {
                        Ok(permit) => match &mut memory {
                            Some(held) => held.merge(permit),
                            None => memory = Some(permit),
                        },
                        Err(_) => {
                            send_error_best_effort(
                                &mut channel,
                                "The other device is busy with other large transfers. Try again when they have finished.",
                            )
                            .await;
                            return;
                        }
                    }
                }
                if last == 1 {
                    break;
                }
            }
            FRAME_CANCEL | FRAME_ERROR => return,
            _ => {
                send_error_best_effort(&mut channel, "Received an unexpected message before the file list.")
                    .await;
                return;
            }
        }
    }

    let offer: Offer = match serde_json::from_slice(&offer_bytes) {
        Ok(offer) => offer,
        Err(_) => {
            send_error_best_effort(&mut channel, "The file list for this transfer was malformed.").await;
            return;
        }
    };
    let validated = match validate_offer(&offer) {
        Ok(validated) => validated,
        Err(message) => {
            send_error_best_effort(&mut channel, &message).await;
            return;
        }
    };
    let from_name = normalize_device_name(&offer.sender_name).unwrap_or_else(|_| "Device".to_string());
    let files_count = offer.files.len();
    let dirs_count = offer.dirs.len();
    let total_bytes = validated.total_bytes;
    let created_at = now_ms();

    // Reject duplicate offers/transfers and keep a cap on unanswered offers.
    let duplicate_transfer = inner.transfers().contains_key(&offer.transfer_id);
    if duplicate_transfer {
        send_error_best_effort(&mut channel, "This transfer was already received or is in progress.").await;
        return;
    }

    let preview: Vec<OfferFileView> = offer
        .files
        .iter()
        .take(OFFER_PREVIEW_FILES)
        .map(|file| OfferFileView {
            path: file.path.clone(),
            size: file.size,
        })
        .collect();
    let (decision_tx, mut decision_rx) = oneshot::channel::<bool>();
    let insert_problem = {
        let mut offers = inner.offers();
        if offers.contains_key(&offer.transfer_id) {
            Some("This transfer is already waiting for an answer on this device.")
        } else if offers.len() >= MAX_PENDING_OFFERS {
            Some("There are too many offers waiting for an answer. Accept or decline some of them first.")
        } else {
            offers.insert(
                offer.transfer_id.clone(),
                PendingOffer {
                    id: offer.transfer_id.clone(),
                    from_name: from_name.clone(),
                    from_address,
                    files_count,
                    dirs_count,
                    total_bytes,
                    preview,
                    created_at,
                    accepted: decision_tx,
                },
            );
            None
        }
    };
    if let Some(message) = insert_problem {
        send_error_best_effort(&mut channel, message).await;
        return;
    }
    inner.publish();

    // --- Wait for the user's decision -------------------------------------------
    let deadline = tokio::time::sleep(OFFER_DECISION_TIMEOUT);
    tokio::pin!(deadline);
    let accepted = loop {
        tokio::select! {
            biased;
            decision = &mut decision_rx => break decision.unwrap_or(false),
            frame = recv_frame(&mut channel) => {
                withdraw_offer(&inner, &offer.transfer_id);
                match frame {
                    Ok((kind, _)) if kind == FRAME_ERROR || kind == FRAME_CANCEL => return,
                    Ok(_) => {
                        send_error_best_effort(&mut channel, "Received an unexpected message while waiting for an answer.").await;
                        return;
                    }
                    Err(_) => return,
                }
            }
            _ = &mut deadline => {
                withdraw_offer(&inner, &offer.transfer_id);
                let declined = Decision { accepted: false, reason: Some("The offer expired.".to_string()) };
                let _ = send_json_frame_timeout(&mut channel, FRAME_DECISION, &declined, CONTROL_TIMEOUT).await;
                return;
            }
        }
    };

    if !accepted {
        withdraw_offer(&inner, &offer.transfer_id);
        let declined = Decision { accepted: false, reason: None };
        let _ = send_json_frame_timeout(&mut channel, FRAME_DECISION, &declined, WRITE_TIMEOUT).await;
        return;
    }

    // --- Accepted: set up the destination, then tell the sender -------------------
    // Problems such as a full disk are reported before any data is sent.
    let _awake = crate::platform::KeepAwake::new();
    // `respond_offer` created the transfer record and its cancellation token in
    // the same step that removed the offer, so the UI never shows a gap.
    let record_id = offer.transfer_id.clone();
    let Some(cancel) = inner.cancels().get(&record_id).cloned() else {
        send_error_best_effort(&mut channel, "The transfer was closed on the other device.").await;
        return;
    };
    let folder = match open_sender_folder(&inner, &from_name, total_bytes).await {
        Ok(folder) => folder,
        Err(problem) => {
            send_error_best_effort(&mut channel, &problem.for_sender).await;
            drain(&mut channel).await;
            inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(problem.message));
            return;
        }
    };
    inner.with_transfer(&record_id, |record| {
        record.save_path = Some(folder.to_string_lossy().to_string());
        record.current_file = offer.files.first().map(|file| file.path.clone());
        // What the sender had to leave out before it made the offer.
        for item in offer.skipped.iter().take(MAX_LISTED_SKIPS) {
            record.add_skipped(SkippedFile {
                path: item.path.chars().take(MAX_REL_PATH_LEN).collect(),
                reason: error_text(item.reason.as_bytes()),
            });
        }
        let left_out = offer.skipped_count.clamp(record.skipped_count, MAX_FILES);
        record.skipped_count = left_out;
        record.files_count += left_out;
    });

    let mut destination = Destination::new(folder);
    let end = match destination.prepare(&validated, &cancel).await {
        Err(_) if cancel.is_cancelled() => ReceiveEnd::Cancelled { notify_peer: true },
        Err(message) => ReceiveEnd::Failed(message),
        Ok(()) => {
            let accepted = Decision { accepted: true, reason: None };
            match send_json_frame_timeout(&mut channel, FRAME_DECISION, &accepted, CONTROL_TIMEOUT).await {
                Err(_) => ReceiveEnd::Failed(
                    "The other device disconnected before the transfer could start.".to_string(),
                ),
                Ok(()) => {
                    inner.with_transfer(&record_id, |record| {
                        record.status = TransferStatus::Transferring;
                        record.started_at = Some(now_ms());
                        record.sample_time = Some(Instant::now());
                    });
                    inner.publish();
                    receive_files(
                        &inner,
                        &record_id,
                        &mut channel,
                        &offer,
                        &validated,
                        &mut destination,
                        &cancel,
                        &from_name,
                    )
                    .await
                }
            }
        }
    };

    let failure = match end {
        ReceiveEnd::Completed => {
            remove_dir(&destination.tmp_dir).await;
            let ack = Ack { ok: true, error: None };
            let _ = send_json_frame_timeout(&mut channel, FRAME_ACK, &ack, CONTROL_TIMEOUT).await;
            inner.finalize_transfer(&record_id, TransferStatus::Completed, None);
            return;
        }
        ReceiveEnd::Cancelled { notify_peer } => {
            if notify_peer {
                send_cancel_best_effort(&mut channel).await;
                drain(&mut channel).await;
            }
            None
        }
        ReceiveEnd::Failed(message) => {
            send_error_best_effort(&mut channel, &message).await;
            drain(&mut channel).await;
            // Telling the sender takes a moment, in which Cancel still works.
            (!cancel.is_cancelled()).then_some(message)
        }
    };

    let Some(message) = failure else {
        let left = destination.discard(&inner).await;
        let problem = (left > 0).then(|| {
            format!(
                "{left} of the files that had already arrived couldn't be deleted. They are still in \"{}\".",
                destination.folder.display()
            )
        });
        inner.finalize_transfer(&record_id, TransferStatus::Cancelled, problem);
        return;
    };
    // Files that already arrived and passed their checksum are worth keeping:
    // losing the Wi-Fi near the end of a bulk transfer must not throw away
    // everything that came before.
    let kept = destination.count_kept().await;
    let message = if kept > 0 {
        remove_dir(&destination.tmp_dir).await;
        format!("{message} {kept} of {files_count} files arrived intact and were kept.")
    } else {
        destination.discard(&inner).await;
        inner.with_transfer(&record_id, |record| record.save_path = None);
        message
    };
    inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(message));
}

/// Keep reading (and discarding) frames until the sender stops. Closing a socket
/// with unread data resets the connection, and the sender would then lose the
/// CANCEL or ERROR frame that explains what happened. The grace period is short
/// so a silent peer can't hold the UI open.
async fn drain(channel: &mut SecureChannel) {
    let _ = tokio::time::timeout(CANCEL_GRACE, async {
        while channel.recv().await.is_ok() {}
    })
    .await;
}

/// Pauses in milliseconds between attempts to delete something, because a virus
/// scanner or a preview may still hold a file open.
const DELETE_ATTEMPTS: [u64; 5] = [0, 100, 300, 1000, 2000];

/// Delete a folder of BeamDrop's own with everything in it.
async fn remove_dir(path: &Path) {
    for delay in DELETE_ATTEMPTS {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        match fs::remove_dir_all(path).await {
            Ok(()) => return,
            Err(error) if error.kind() == ErrorKind::NotFound => return,
            Err(_) => {}
        }
    }
}

/// Move a finished file into place. Virus scanners and the search indexer often
/// open a new file for a moment, which makes Windows refuse the rename; with
/// thousands of files that is bound to happen, so wait for them.
fn move_into_place(from: &Path, to: &Path) -> std::io::Result<()> {
    for delay in [20u64, 50, 100, 250, 500, 1000, 2000, 4000] {
        match std::fs::rename(from, to) {
            Err(error)
                if error.kind() == ErrorKind::PermissionDenied
                    || matches!(error.raw_os_error(), Some(32 | 33)) =>
            {
                std::thread::sleep(Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    std::fs::rename(from, to)
}

/// Give a finished file a name that must not be taken yet.
fn move_to_new(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(result) = rename_to_new(from, to) {
        return result;
    }
    // An empty file claims the name first, because a rename alone would replace
    // a file that is already there.
    std::fs::File::create_new(to)?;
    move_into_place(from, to).inspect_err(|_| {
        let _ = std::fs::remove_file(to);
    })
}

/// The same in one step, which is much faster for thousands of files. Returns
/// `None` where the disk's file system can't do it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn rename_to_new(from: &Path, to: &Path) -> Option<std::io::Result<()>> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(from.as_os_str().as_bytes()).ok()?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes()).ok()?;
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Some(Ok(()));
    }
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM) => None,
        _ => Some(Err(error)),
    }
}

enum ReceiveEnd {
    Completed,
    /// `notify_peer` is true when this laptop cancelled (the sender should be
    /// told), false when the sender's own CANCEL frame caused the stop.
    Cancelled { notify_peer: bool },
    Failed(String),
}

struct ActiveFile {
    part: Part,
    hasher: blake3::Hasher,
    received: u64,
}

/// Where a file is until all of it has arrived and its checksum fits.
enum Part {
    Disk(File),
    Memory(Vec<u8>),
}

impl Part {
    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Part::Disk(file) => file.write_all(data).await,
            Part::Memory(bytes) => {
                bytes.extend_from_slice(data);
                Ok(())
            }
        }
    }
}

/// A file that arrived in full and only needs its real name.
enum Complete {
    Disk(PathBuf),
    Memory(Vec<u8>),
}

/// A rename in Android's shared storage changes the file's date on the disk to
/// the current time, but Android keeps showing the old date until it forgets the
/// file. `SavedFile` would then take it for one that the user has changed.
const RENAME_LOSES_DATE: bool = cfg!(target_os = "android");

/// Android keeps an index of every name in the shared storage, so a temporary
/// file and its rename take about six times as long there as one new file. With
/// thousands of small files that is most of the transfer, so they are written
/// once, under their real name. Other systems rename quickly, and there a
/// temporary file keeps a crash from leaving half a file that looks finished.
fn waits_in_memory(size: u64) -> bool {
    cfg!(target_os = "android") && size <= 1024 * 1024
}

/// The offer ended without a transfer: the sender left or time ran out. If the
/// user pressed Accept at that very moment, close the transfer it created.
fn withdraw_offer(inner: &Inner, offer_id: &str) {
    let removed = inner.offers().remove(offer_id).is_some();
    if inner.transfers().contains_key(offer_id) {
        inner.finalize_transfer(
            offer_id,
            TransferStatus::Failed,
            Some("The other device withdrew the transfer before it could start.".to_string()),
        );
    } else if removed {
        inner.publish();
    }
}

struct FolderProblem {
    message: String,
    /// Without the path, which can contain the user's name.
    for_sender: String,
}

impl FolderProblem {
    fn new(message: String) -> Self {
        FolderProblem {
            message,
            for_sender: "The folder for received files couldn't be opened.".to_string(),
        }
    }
}

/// Open the sender's folder inside the configured download directory. Every
/// transfer from the same laptop is saved there.
async fn open_sender_folder(
    inner: &Inner,
    sender_name: &str,
    total_bytes: u64,
) -> Result<PathBuf, FolderProblem> {
    let base = inner.local_read().download_dir.clone();
    fs::create_dir_all(&base).await.map_err(|error| {
        FolderProblem::new(format!(
            "BeamDrop couldn't create the download folder \"{}\": {error}",
            base.display()
        ))
    })?;
    if let Some(free) = crate::platform::free_space(&base) {
        if free < total_bytes {
            let message = format!(
                "There isn't enough free space on the receiving device: this transfer needs {} and only {} is left.",
                human_size(total_bytes),
                human_size(free)
            );
            return Err(FolderProblem {
                for_sender: message.clone(),
                message,
            });
        }
    }
    let name = sanitize_folder_component(sender_name);
    let mut number = 1u32;
    loop {
        let folder = match number {
            1 => base.join(&name),
            _ => base.join(numbered_name(&name, true, number)),
        };
        match fs::create_dir(&folder).await {
            Ok(()) => {
                inner.own_folders().insert(folder.clone());
                return Ok(folder);
            }
            Err(_) if folder.is_dir() => return Ok(folder),
            // Another transfer from this sender was just cancelled, and its empty
            // folder disappeared after `create_dir` had found it.
            Err(error)
                if error.kind() == ErrorKind::AlreadyExists
                    && folder.symlink_metadata().is_err() => {}
            // A file has this name.
            Err(_) if number < 1000 && folder.symlink_metadata().is_ok() => number += 1,
            Err(error) => {
                return Err(FolderProblem::new(format!(
                    "BeamDrop couldn't create the save folder \"{}\": {error}",
                    folder.display()
                )))
            }
        }
    }
}

/// A file this transfer saved, with enough detail to recognise it later. If the
/// user has changed, replaced or moved it since, it is no longer BeamDrop's to
/// delete.
struct SavedFile {
    path: PathBuf,
    stamp: Stamp,
}

#[derive(PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: Option<SystemTime>,
    id: (u64, u64),
}

impl Stamp {
    fn of(path: &Path) -> std::io::Result<Self> {
        let data = path.symlink_metadata()?;
        #[cfg(unix)]
        let id = {
            use std::os::unix::fs::MetadataExt;
            (data.dev(), data.ino())
        };
        #[cfg(windows)]
        let id = {
            use std::os::windows::fs::MetadataExt;
            (data.creation_time(), 0)
        };
        #[cfg(not(any(unix, windows)))]
        let id = (0, 0);
        Ok(Stamp {
            size: data.len(),
            modified: data.modified().ok(),
            id,
        })
    }
}

impl SavedFile {
    fn is_there(&self) -> bool {
        Stamp::of(&self.path).is_ok_and(|now| now == self.stamp)
    }

    /// Returns false if the file is still there and should be tried again.
    fn delete(&self) -> bool {
        !self.is_there() || std::fs::remove_file(&self.path).is_ok()
    }
}

/// Returns false if the folder is still there and should be tried again. One
/// that holds something from the user stays for good.
fn remove_empty_dir(path: &Path) -> bool {
    match std::fs::remove_dir(path) {
        Ok(()) => true,
        Err(error) => matches!(error.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty),
    }
}

/// Where one transfer is saved. The sender's folder is shared with earlier
/// transfers, and possibly with others running right now, so this keeps track of
/// what belongs to this transfer: nothing else is ever overwritten or deleted.
struct Destination {
    folder: PathBuf,
    /// Partial downloads live in a random hidden subfolder so their names can
    /// never collide with real files.
    tmp_dir: PathBuf,
    /// Top-level folders created for this transfer, by their lower-case name in
    /// the offer. The name on disk differs if the original was taken.
    roots: HashMap<String, PathBuf>,
    /// Every folder and file created for this transfer, in that order.
    dirs: Vec<PathBuf>,
    files: Vec<SavedFile>,
}

impl Destination {
    fn new(folder: PathBuf) -> Self {
        let tmp_dir = folder.join(format!("{TMP_PREFIX}{}", Uuid::new_v4().simple()));
        Destination {
            folder,
            tmp_dir,
            roots: HashMap::new(),
            dirs: Vec::new(),
            files: Vec::new(),
        }
    }

    /// Create the temporary folder and every folder of the offer.
    async fn prepare(
        &mut self,
        validated: &ValidatedOffer,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        // Listed folders plus every file's parent, in case the sender left one out.
        let mut seen: HashSet<&Path> = HashSet::new();
        let dirs: Vec<PathBuf> = validated
            .dirs
            .iter()
            .map(PathBuf::as_path)
            .chain(validated.files.iter().filter_map(|file| file.rel.parent()))
            .filter(|dir| !dir.as_os_str().is_empty() && seen.insert(dir))
            .map(Path::to_path_buf)
            .collect();
        let mut destination = std::mem::replace(self, Destination::new(self.folder.clone()));
        let cancel = cancel.clone();
        let (destination, result) = tokio::task::spawn_blocking(move || {
            let result = destination.create_folders(&dirs, &cancel);
            (destination, result)
        })
        .await
        .map_err(|error| format!("BeamDrop couldn't prepare the save folder: {error}"))?;
        *self = destination;
        result
    }

    fn create_folders(&mut self, dirs: &[PathBuf], cancel: &CancellationToken) -> Result<(), String> {
        // Also recreates the sender's folder if a cancelled transfer just removed it.
        std::fs::create_dir_all(&self.tmp_dir)
            .map_err(|error| format!("BeamDrop couldn't prepare the save folder: {error}"))?;
        for dir in dirs {
            if cancel.is_cancelled() {
                return Err("Cancelled.".to_string());
            }
            self.create_folder(dir).map_err(|error| {
                format!(
                    "BeamDrop couldn't create the folder \"{}\": {error}",
                    dir.to_string_lossy().replace('\\', "/")
                )
            })?;
        }
        Ok(())
    }

    fn create_folder(&mut self, dir: &Path) -> std::io::Result<()> {
        let (name, key) = root_of(dir);
        if !self.roots.contains_key(&key) {
            let (root, ()) =
                claim_name(&self.folder, &name, true, |path| std::fs::create_dir(path))?;
            self.dirs.push(root.clone());
            self.roots.insert(key, root);
        }
        // The parts below the top-level folder, each of which may be missing.
        let mut path = PathBuf::new();
        for part in dir.components() {
            path.push(part);
            let on_disk = self.locate(&path);
            match std::fs::create_dir(&on_disk) {
                Ok(()) => self.dirs.push(on_disk),
                Err(_) if on_disk.is_dir() => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Path on disk for something inside one of this transfer's folders.
    fn locate(&self, rel: &Path) -> PathBuf {
        let name = |part: Component| disk_name(&part.as_os_str().to_string_lossy()).into_owned();
        match self.roots.get(&root_of(rel).1) {
            Some(root) => {
                let mut path = root.clone();
                path.extend(rel.components().skip(1).map(name));
                path
            }
            None => self.folder.join(rel.components().map(name).collect::<PathBuf>()),
        }
    }

    /// Give a finished file its real name, or a numbered one if the user already
    /// has a file with that name there.
    async fn save(
        &mut self,
        file: Complete,
        modified: Option<SystemTime>,
        rel: &Path,
    ) -> std::io::Result<()> {
        let folder = match rel.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => self.locate(parent),
            _ => self.folder.clone(),
        };
        let name = rel
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let saved = tokio::task::spawn_blocking(move || {
            let path = match file {
                Complete::Disk(part) => {
                    let (path, ()) =
                        claim_name(&folder, &name, false, |path| move_to_new(&part, path))?;
                    if RENAME_LOSES_DATE {
                        if let Ok(file) = std::fs::File::options().write(true).open(&path) {
                            let _ = file.set_modified(modified.unwrap_or_else(SystemTime::now));
                        }
                    }
                    path
                }
                Complete::Memory(bytes) => {
                    let (path, mut file) =
                        claim_name(&folder, &name, false, |path| std::fs::File::create_new(path))?;
                    if let Err(error) = file.write_all(&bytes) {
                        drop(file);
                        let _ = std::fs::remove_file(&path);
                        return Err(error);
                    }
                    let _ = file.set_modified(modified.unwrap_or_else(SystemTime::now));
                    path
                }
            };
            let stamp = Stamp::of(&path)?;
            Ok::<_, std::io::Error>(SavedFile { path, stamp })
        })
        .await
        .map_err(std::io::Error::other)??;
        self.files.push(saved);
        Ok(())
    }

    /// How many of the saved files are still where they were put.
    async fn count_kept(&mut self) -> usize {
        let files = std::mem::take(&mut self.files);
        let (files, kept) = tokio::task::spawn_blocking(move || {
            let kept = files.iter().filter(|file| file.is_there()).count();
            (files, kept)
        })
        .await
        .unwrap_or_default();
        self.files = files;
        kept
    }

    /// Delete everything this transfer saved, and the folders this leaves empty.
    /// Returns how many files couldn't be deleted.
    async fn discard(&mut self, inner: &Inner) -> usize {
        remove_dir(&self.tmp_dir).await;
        for delay in DELETE_ATTEMPTS {
            if self.files.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let mut files = std::mem::take(&mut self.files);
            self.files = tokio::task::spawn_blocking(move || {
                files.retain(|file| !file.delete());
                files
            })
            .await
            .unwrap_or_default();
        }
        // The deepest folders come last, and have to go first.
        self.dirs.reverse();
        for delay in DELETE_ATTEMPTS {
            if self.dirs.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let mut dirs = std::mem::take(&mut self.dirs);
            self.dirs = tokio::task::spawn_blocking(move || {
                dirs.retain(|dir| !remove_empty_dir(dir));
                dirs
            })
            .await
            .unwrap_or_default();
        }
        // Fails, as intended, while anything else is in there.
        if inner.own_folders().contains(&self.folder) {
            let _ = std::fs::remove_dir(&self.folder);
        }
        self.files.len()
    }
}

/// The first component of an offered path, as sent and as a lookup key.
fn root_of(rel: &Path) -> (String, String) {
    let name = rel
        .components()
        .next()
        .map(|part| part.as_os_str().to_string_lossy().to_string())
        .unwrap_or_default();
    let key = name.to_lowercase();
    (name, key)
}

/// The name under which `name` is stored on this computer. Windows allows 255
/// UTF-16 units, which is up to 765 bytes, while Linux and Android stop at 255
/// bytes. A shortened name keeps its extension and gets part of its checksum, so
/// that two long names which start alike stay different.
fn disk_name(name: &str) -> Cow<'_, str> {
    const MAX_BYTES: usize = 255;
    if name.len() <= MAX_BYTES || !cfg!(any(target_os = "linux", target_os = "android")) {
        return name.into();
    }
    let extension = match name.rfind('.') {
        Some(dot) if dot > 0 && name.len() - dot <= MAX_EXTENSION_LEN => &name[dot..],
        _ => "",
    };
    let mark = format!("~{}", &blake3::hash(name.as_bytes()).to_hex()[..8]);
    let mut end = MAX_BYTES - mark.len() - extension.len();
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{mark}{extension}", &name[..end]).into()
}

/// Delete the temporary folders of transfers that a crash or a power cut ended
/// before `started`. Finished files are never inside them.
pub(super) fn remove_leftovers(downloads: &Path, started: SystemTime) {
    let folders = |path: &Path| {
        std::fs::read_dir(path)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .collect::<Vec<_>>()
    };
    for sender in folders(downloads) {
        for folder in folders(&sender.path()) {
            let ours = folder
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix(TMP_PREFIX))
                .is_some_and(|id| id.len() == 32 && Uuid::parse_str(id).is_ok());
            // Some disks store times in steps of two seconds.
            let before = |time: SystemTime| time + Duration::from_secs(10) < started;
            if ours && folder.metadata().and_then(|data| data.modified()).is_ok_and(before) {
                let _ = std::fs::remove_dir_all(folder.path());
            }
        }
    }
}

/// Create `name` in `folder`, or "name (2)", "name (3)", ... if it is taken.
/// `create` must fail when the path already exists.
fn claim_name<T>(
    folder: &Path,
    name: &str,
    is_dir: bool,
    create: impl Fn(&Path) -> std::io::Result<T>,
) -> std::io::Result<(PathBuf, T)> {
    let mut number = 1u32;
    loop {
        let path = if number == 1 {
            folder.join(&*disk_name(name))
        } else {
            folder.join(&*disk_name(&numbered_name(name, is_dir, number)))
        };
        match create(&path) {
            Ok(created) => return Ok((path, created)),
            // Windows can report a taken name as "access denied".
            Err(error)
                if number < 100_000
                    && (error.kind() == ErrorKind::AlreadyExists
                        || path.symlink_metadata().is_ok()) =>
            {
                number += 1
            }
            Err(error) => return Err(error),
        }
    }
}

fn human_size(bytes: u64) -> String {
    let mut value = bytes as f64;
    for unit in ["bytes", "KB", "MB", "GB"] {
        if value < 1024.0 {
            return if unit == "bytes" {
                format!("{bytes} bytes")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1024.0;
    }
    format!("{value:.1} TB")
}

async fn open_part(tmp_dir: &Path, index: usize, size: u64) -> Result<Part, String> {
    if waits_in_memory(size) {
        return Ok(Part::Memory(Vec::new()));
    }
    let part_path = tmp_dir.join(format!("{index}.part"));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .await
        .map(Part::Disk)
        .map_err(|error| format!("BeamDrop couldn't create a file on disk: {error}. Check that the download folder has enough free space."))
}

#[allow(clippy::too_many_arguments)]
async fn receive_files(
    inner: &Inner,
    transfer_id: &str,
    channel: &mut SecureChannel,
    offer: &Offer,
    validated: &ValidatedOffer,
    destination: &mut Destination,
    cancel: &CancellationToken,
    peer_name: &str,
) -> ReceiveEnd {
    let tmp_dir = destination.tmp_dir.clone();
    let mut file_index: usize = 0;
    let mut active: Option<ActiveFile> = None;
    let mut total_received: u64 = 0;

    loop {
        if cancel.is_cancelled() {
            return ReceiveEnd::Cancelled { notify_peer: true };
        }
        let idle = tokio::time::sleep(DATA_IDLE_TIMEOUT);
        tokio::pin!(idle);
        let frame = tokio::select! {
            biased;
            _ = cancel.cancelled() => return ReceiveEnd::Cancelled { notify_peer: true },
            _ = &mut idle => {
                return ReceiveEnd::Failed(format!(
                    "{peer_name} stopped sending for more than {} seconds, so the transfer was stopped.",
                    DATA_IDLE_TIMEOUT.as_secs()
                ))
            }
            result = recv_frame(channel) => result,
        };
        let (kind, payload) = match frame {
            Ok(frame) => frame,
            Err(error) => {
                if cancel.is_cancelled() {
                    return ReceiveEnd::Cancelled { notify_peer: true };
                }
                return ReceiveEnd::Failed(describe_net_error(&error, peer_name));
            }
        };

        match kind {
            FRAME_DATA => {
                let Some(expected) = validated.files.get(file_index) else {
                    return ReceiveEnd::Failed(
                        "The sender sent more data than the file list describes.".to_string(),
                    );
                };
                if active.is_none() {
                    match open_part(&tmp_dir, file_index, expected.size).await {
                        Ok(part) => {
                            active = Some(ActiveFile {
                                part,
                                hasher: blake3::Hasher::new(),
                                received: 0,
                            })
                        }
                        Err(message) => return ReceiveEnd::Failed(message),
                    }
                }
                let current = active.as_mut().expect("active file was just opened");
                let display = &offer.files[file_index].path;
                if current.received + payload.len() as u64 > expected.size {
                    return ReceiveEnd::Failed(format!(
                        "\"{display}\" is larger than the sender announced. The transfer was stopped."
                    ));
                }
                if let Err(error) = current.part.write(&payload).await {
                    return ReceiveEnd::Failed(format!(
                        "Couldn't write \"{display}\" to disk: {error}. Check that the download folder has enough free space."
                    ));
                }
                current.hasher.update(&payload);
                current.received += payload.len() as u64;
                total_received += payload.len() as u64;
                inner.update_progress(transfer_id, total_received, None, false);
            }
            FRAME_FILE_END => {
                let Some(expected) = validated.files.get(file_index) else {
                    return ReceiveEnd::Failed(
                        "The sender sent an unexpected end-of-file marker.".to_string(),
                    );
                };
                let display = &offer.files[file_index].path;
                let current = match active.take() {
                    Some(current) => current,
                    None => match open_part(&tmp_dir, file_index, expected.size).await {
                        Ok(part) => ActiveFile {
                            part,
                            hasher: blake3::Hasher::new(),
                            received: 0,
                        },
                        Err(message) => return ReceiveEnd::Failed(message),
                    },
                };
                if payload.len() != 32 {
                    return ReceiveEnd::Failed("The sender sent an invalid file checksum.".to_string());
                }
                if current.received != expected.size {
                    return ReceiveEnd::Failed(format!(
                        "\"{display}\" changed while it was being sent (expected {} bytes, received {}). The transfer was stopped.",
                        expected.size, current.received
                    ));
                }
                let actual = current.hasher.finalize();
                if actual.as_bytes()[..] != payload[..] {
                    return ReceiveEnd::Failed(format!(
                        "\"{display}\" didn't arrive intact (checksum mismatch). The file may have changed while it was being sent; try again."
                    ));
                }
                // Keep the document's own date. Not worth failing a transfer for.
                let modified = expected
                    .modified
                    .and_then(|ms| UNIX_EPOCH.checked_add(Duration::from_millis(ms)));
                let complete = match current.part {
                    Part::Memory(bytes) => Complete::Memory(bytes),
                    Part::Disk(mut file) => {
                        if let Err(error) = file.flush().await {
                            return ReceiveEnd::Failed(format!(
                                "Couldn't finish writing \"{display}\" to disk: {error}"
                            ));
                        }
                        let file = file.into_std().await;
                        if let Some(time) = modified {
                            let _ = file.set_modified(time);
                        }
                        drop(file);
                        Complete::Disk(tmp_dir.join(format!("{file_index}.part")))
                    }
                };
                if let Err(error) = destination.save(complete, modified, &expected.rel).await {
                    return ReceiveEnd::Failed(format!(
                        "Couldn't finish saving \"{display}\": {error}"
                    ));
                }
                file_index += 1;
                inner.with_transfer(transfer_id, |record| {
                    if let Some(next) = offer.files.get(file_index) {
                        record.current_file = Some(next.path.clone());
                    }
                });
                inner.file_done(transfer_id, total_received);
            }
            FRAME_FILE_SKIP => {
                let Some(expected) = validated.files.get(file_index) else {
                    return ReceiveEnd::Failed(
                        "The sender sent an unexpected message during the transfer.".to_string(),
                    );
                };
                if let Some(ActiveFile { part, received, .. }) = active.take() {
                    total_received -= received;
                    if let Part::Disk(file) = part {
                        drop(file.into_std().await);
                        let _ = fs::remove_file(tmp_dir.join(format!("{file_index}.part"))).await;
                    }
                }
                inner.file_skipped(
                    transfer_id,
                    &offer.files[file_index].path,
                    error_text(&payload),
                    expected.size,
                    total_received,
                );
                file_index += 1;
            }
            FRAME_PING => {}
            FRAME_COMPLETE => {
                if active.is_some() || file_index != validated.files.len() {
                    return ReceiveEnd::Failed(
                        "The sender finished before every file arrived.".to_string(),
                    );
                }
                return ReceiveEnd::Completed;
            }
            FRAME_CANCEL => return ReceiveEnd::Cancelled { notify_peer: false },
            FRAME_ERROR => return ReceiveEnd::Failed(remote_error(peer_name, &payload)),
            _ => {
                return ReceiveEnd::Failed(
                    "The sender sent an unexpected message during the transfer.".to_string(),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_file_held_in_memory_is_saved_like_any_other() {
        let folder = std::env::temp_dir().join(format!("beamdrop-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("notes.txt"), "from the user").unwrap();
        let date = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        let mut destination = Destination::new(folder.clone());

        for (rel, bytes) in [("notes.txt", "from the sender"), ("empty.txt", "")] {
            let file = Complete::Memory(bytes.into());
            destination.save(file, Some(date), Path::new(rel)).await.unwrap();
        }

        let read = |name: &str| std::fs::read_to_string(folder.join(name)).unwrap();
        assert_eq!(read("notes.txt"), "from the user");
        assert_eq!(read("notes (2).txt"), "from the sender");
        assert_eq!(read("empty.txt"), "");
        let saved = std::fs::metadata(folder.join("notes (2).txt")).unwrap();
        assert_eq!(saved.modified().unwrap(), date);
        assert_eq!(destination.count_kept().await, 2);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
