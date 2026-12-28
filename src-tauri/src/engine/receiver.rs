//! Incoming transfers: accept an encrypted connection, present the offer to the
//! user, then receive, verify, and save the files.

use super::wire::*;
use super::*;
use crate::crypto::{SecureChannel, SecurityError};
use crate::protocol::*;
use std::io::ErrorKind;
use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const OFFER_PREVIEW_FILES: usize = 50;
/// Start of the name of a transfer's temporary folder. A random ID follows.
const TMP_PREFIX: &str = ".beamdrop-";

pub(super) async fn handle_incoming(inner: Arc<Inner>, stream: TcpStream, peer_addr: SocketAddr) {
    let _ = stream.set_nodelay(true);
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
            "This laptop uses a different version of BeamDrop. Install the same version on both laptops and try again.",
        )
        .await;
        return;
    }

    // --- Offer (may span several frames) ---------------------------------------
    let mut offer_bytes: Vec<u8> = Vec::new();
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
    let from_name = normalize_device_name(&offer.sender_name).unwrap_or_else(|_| "Laptop".to_string());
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
            Some("This transfer is already waiting for an answer on this laptop.")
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
        send_error_best_effort(&mut channel, "The transfer was closed on the other laptop.").await;
        return;
    };
    let folder = match open_sender_folder(&inner, &from_name, total_bytes).await {
        Ok(folder) => folder,
        Err(message) => {
            send_error_best_effort(&mut channel, &message).await;
            drain(&mut channel).await;
            inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(message));
            return;
        }
    };
    inner.with_transfer(&record_id, |record| {
        record.save_path = Some(folder.to_string_lossy().to_string());
        record.current_file = offer.files.first().map(|file| file.path.clone());
    });

    let mut destination = match Destination::new(folder).prepare(&validated).await {
        Ok(destination) => destination,
        Err(message) => {
            send_error_best_effort(&mut channel, &message).await;
            inner.with_transfer(&record_id, |record| record.save_path = None);
            inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(message));
            return;
        }
    };
    let accepted_message = Decision { accepted: true, reason: None };
    if send_json_frame_timeout(&mut channel, FRAME_DECISION, &accepted_message, CONTROL_TIMEOUT)
        .await
        .is_err()
    {
        destination.discard().await;
        inner.with_transfer(&record_id, |record| record.save_path = None);
        inner.finalize_transfer(
            &record_id,
            TransferStatus::Failed,
            Some("The other laptop disconnected before the transfer could start.".to_string()),
        );
        return;
    }

    inner.with_transfer(&record_id, |record| {
        record.status = TransferStatus::Transferring;
        record.started_at = Some(now_ms());
        record.sample_time = Some(Instant::now());
    });
    inner.publish();

    let end = receive_files(
        &inner,
        &record_id,
        &mut channel,
        &offer,
        &validated,
        &mut destination,
        &cancel,
        &from_name,
    )
    .await;

    match end {
        ReceiveEnd::Completed => {
            remove_dir(&destination.tmp_dir).await;
            let ack = Ack { ok: true, error: None };
            let _ = send_json_frame_timeout(&mut channel, FRAME_ACK, &ack, CONTROL_TIMEOUT).await;
            inner.finalize_transfer(&record_id, TransferStatus::Completed, None);
        }
        ReceiveEnd::Cancelled { notify_peer } => {
            if notify_peer {
                send_cancel_best_effort(&mut channel).await;
                drain(&mut channel).await;
            }
            destination.discard().await;
            inner.finalize_transfer(&record_id, TransferStatus::Cancelled, None);
        }
        ReceiveEnd::Failed(message) => {
            send_error_best_effort(&mut channel, &message).await;
            drain(&mut channel).await;
            // Files that already arrived and passed their checksum are worth
            // keeping: losing the Wi-Fi near the end of a bulk transfer must
            // not throw away everything that came before.
            let saved = inner
                .with_transfer(&record_id, |record| record.files_done)
                .unwrap_or(0);
            let message = if saved > 0 {
                remove_dir(&destination.tmp_dir).await;
                format!("{message} {saved} of {files_count} files arrived intact and were kept.")
            } else {
                destination.discard().await;
                inner.with_transfer(&record_id, |record| record.save_path = None);
                message
            };
            inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(message));
        }
    }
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

/// Delete a folder, retrying while a virus scanner still holds a file in it.
async fn remove_dir(path: &Path) {
    for delay in [0u64, 100, 300, 1000, 2000] {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        match fs::remove_dir_all(path).await {
            Ok(()) => return,
            Err(error) if error.kind() == ErrorKind::NotFound => return,
            Err(_) => {}
        }
    }
}

/// Delete a file, with the same patience as `remove_dir`.
async fn remove_file(path: &Path) {
    for delay in [0u64, 100, 300, 1000, 2000] {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        match fs::remove_file(path).await {
            Ok(()) => return,
            Err(error) if error.kind() == ErrorKind::NotFound => return,
            Err(_) => {}
        }
    }
}

/// Move a finished file into place. Virus scanners and the search indexer often
/// open a new file for a moment, which makes Windows refuse the rename; with
/// thousands of files that is bound to happen, so wait for them.
async fn move_into_place(from: &Path, to: &Path) -> std::io::Result<()> {
    for delay in [20u64, 50, 100, 250, 500, 1000, 2000, 4000] {
        match fs::rename(from, to).await {
            Err(error)
                if error.kind() == ErrorKind::PermissionDenied
                    || matches!(error.raw_os_error(), Some(32 | 33)) =>
            {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            result => return result,
        }
    }
    fs::rename(from, to).await
}

enum ReceiveEnd {
    Completed,
    /// `notify_peer` is true when this laptop cancelled (the sender should be
    /// told), false when the sender's own CANCEL frame caused the stop.
    Cancelled { notify_peer: bool },
    Failed(String),
}

struct ActiveFile {
    file: File,
    hasher: blake3::Hasher,
    received: u64,
}

/// The offer ended without a transfer: the sender left or time ran out. If the
/// user pressed Accept at that very moment, close the transfer it created.
fn withdraw_offer(inner: &Inner, offer_id: &str) {
    let removed = inner.offers().remove(offer_id).is_some();
    if inner.transfers().contains_key(offer_id) {
        inner.finalize_transfer(
            offer_id,
            TransferStatus::Failed,
            Some("The other laptop withdrew the transfer before it could start.".to_string()),
        );
    } else if removed {
        inner.publish();
    }
}

/// Open the sender's folder inside the configured download directory. Every
/// transfer from the same laptop is saved there.
async fn open_sender_folder(
    inner: &Inner,
    sender_name: &str,
    total_bytes: u64,
) -> Result<PathBuf, String> {
    let base = inner.local_read().download_dir.clone();
    fs::create_dir_all(&base).await.map_err(|error| {
        format!(
            "BeamDrop couldn't create the download folder \"{}\": {error}",
            base.display()
        )
    })?;
    if let Some(free) = crate::platform::free_space(&base) {
        if free < total_bytes {
            return Err(format!(
                "There isn't enough free space on the receiving laptop: this transfer needs {} and \"{}\" has {} left.",
                human_size(total_bytes),
                base.display(),
                human_size(free)
            ));
        }
    }
    let folder = base.join(sanitize_folder_component(sender_name));
    fs::create_dir_all(&folder).await.map_err(|error| {
        format!(
            "BeamDrop couldn't create the save folder \"{}\": {error}",
            folder.display()
        )
    })?;
    Ok(folder)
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
    /// Files saved directly in the sender's folder.
    files: Vec<PathBuf>,
}

impl Destination {
    fn new(folder: PathBuf) -> Self {
        let tmp_dir = folder.join(format!("{TMP_PREFIX}{}", Uuid::new_v4().simple()));
        Destination {
            folder,
            tmp_dir,
            roots: HashMap::new(),
            files: Vec::new(),
        }
    }

    /// Create the temporary folder and every folder of the offer.
    async fn prepare(mut self, validated: &ValidatedOffer) -> Result<Self, String> {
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
        let (destination, result) = tokio::task::spawn_blocking(move || {
            let result = self.create_folders(&dirs);
            (self, result)
        })
        .await
        .map_err(|error| format!("BeamDrop couldn't prepare the save folder: {error}"))?;
        if let Err(message) = result {
            destination.discard().await;
            return Err(message);
        }
        Ok(destination)
    }

    fn create_folders(&mut self, dirs: &[PathBuf]) -> Result<(), String> {
        // Also recreates the sender's folder if a cancelled transfer just removed it.
        std::fs::create_dir_all(&self.tmp_dir)
            .map_err(|error| format!("BeamDrop couldn't prepare the save folder: {error}"))?;
        for dir in dirs {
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
            let root = claim_name(&self.folder, &name, true, |path| std::fs::create_dir(path))?;
            self.roots.insert(key, root);
        }
        std::fs::create_dir_all(self.locate(dir))
    }

    /// Path on disk for something inside one of this transfer's folders.
    fn locate(&self, rel: &Path) -> PathBuf {
        let name = |part: Component| disk_name(&part.as_os_str().to_string_lossy()).into_owned();
        match self.roots.get(&root_of(rel).1) {
            Some(root) => root.join(rel.components().skip(1).map(name).collect::<PathBuf>()),
            None => self.folder.join(rel.components().map(name).collect::<PathBuf>()),
        }
    }

    /// Give a finished file its real name.
    async fn save(&mut self, part: &Path, rel: &Path) -> std::io::Result<()> {
        if rel.components().count() > 1 {
            return move_into_place(part, &self.locate(rel)).await;
        }
        // An empty file claims the name first, because a rename alone would
        // replace a file that is already there.
        let (folder, name) = (self.folder.clone(), root_of(rel).0);
        let path = tokio::task::spawn_blocking(move || {
            claim_name(&folder, &name, false, |path| {
                std::fs::File::create_new(path).map(drop)
            })
        })
        .await
        .map_err(std::io::Error::other)??;
        if let Err(error) = move_into_place(part, &path).await {
            let _ = fs::remove_file(&path).await;
            return Err(error);
        }
        self.files.push(path);
        Ok(())
    }

    /// Delete everything this transfer saved, and the sender's folder if that
    /// leaves it empty.
    async fn discard(&self) {
        remove_dir(&self.tmp_dir).await;
        for root in self.roots.values() {
            remove_dir(root).await;
        }
        for file in &self.files {
            remove_file(file).await;
        }
        // Fails, as intended, while anything else is in there.
        let _ = fs::remove_dir(&self.folder).await;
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
        Some(dot) if dot > 0 && name.len() - dot <= 32 => &name[dot..],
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
fn claim_name(
    folder: &Path,
    name: &str,
    is_dir: bool,
    create: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<PathBuf> {
    let mut number = 1u32;
    loop {
        let path = if number == 1 {
            folder.join(&*disk_name(name))
        } else {
            folder.join(&*disk_name(&numbered_name(name, is_dir, number)))
        };
        match create(&path) {
            Ok(()) => return Ok(path),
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

async fn open_part_file(tmp_dir: &Path, index: usize) -> Result<File, String> {
    let part_path = tmp_dir.join(format!("{index}.part"));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .await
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
                    match open_part_file(&tmp_dir, file_index).await {
                        Ok(file) => {
                            active = Some(ActiveFile {
                                file,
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
                if let Err(error) = current.file.write_all(&payload).await {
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
                    None => match open_part_file(&tmp_dir, file_index).await {
                        Ok(file) => ActiveFile {
                            file,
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
                let ActiveFile { mut file, .. } = current;
                if let Err(error) = file.flush().await {
                    return ReceiveEnd::Failed(format!(
                        "Couldn't finish writing \"{display}\" to disk: {error}"
                    ));
                }
                // Keep the document's own date. Not worth failing a transfer for.
                let file = file.into_std().await;
                if let Some(time) = expected
                    .modified
                    .and_then(|ms| UNIX_EPOCH.checked_add(Duration::from_millis(ms)))
                {
                    let _ = file.set_modified(time);
                }
                drop(file);
                let part_path = tmp_dir.join(format!("{file_index}.part"));
                if let Err(error) = destination.save(&part_path, &expected.rel).await {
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
                if let Some(ActiveFile { file, received, .. }) = active.take() {
                    total_received -= received;
                    drop(file.into_std().await);
                    let _ = fs::remove_file(tmp_dir.join(format!("{file_index}.part"))).await;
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
            FRAME_ERROR => return ReceiveEnd::Failed(error_text(&payload)),
            _ => {
                return ReceiveEnd::Failed(
                    "The sender sent an unexpected message during the transfer.".to_string(),
                )
            }
        }
    }
}
