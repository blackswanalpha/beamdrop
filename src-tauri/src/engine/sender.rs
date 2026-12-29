//! Outgoing transfers: scan the selected files, connect to the peer, run the
//! Noise handshake, offer the manifest, and stream the files.
//!
//! One bad file never stops a bulk transfer: anything that can't be read is
//! skipped, reported to both laptops, and the rest carries on.

use super::wire::*;
use super::*;
use crate::crypto::{SecureChannel, SecurityError};
use crate::protocol::*;
use std::collections::HashSet;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// Bytes read from disk at a time, and how many such blocks may be waiting.
const READ_BLOCK: usize = DATA_CHUNK_SIZE * 16;
const READ_AHEAD_BLOCKS: usize = 4;
/// Extra time on top of the receiver's own offer deadline, so its answer (or
/// "the offer expired") always arrives before this side gives up.
const DECISION_GRACE: Duration = Duration::from_secs(60);
/// How long to wait for the receiver's last word once the user pressed Cancel.
const LATE_CANCEL_WAIT: Duration = Duration::from_secs(15);
/// Time to save one small file on a slow disk with a busy virus scanner.
const ACK_TIME_PER_FILE: Duration = Duration::from_millis(100);

#[derive(Clone)]
struct ScanFile {
    /// Forward-slash relative path as sent in the offer.
    rel: String,
    content: Content,
    size: u64,
}

/// Where the bytes of a file come from.
#[derive(Clone)]
enum Content {
    Disk(PathBuf),
    Shared(SharedFile),
}

impl Content {
    fn open(&self) -> std::io::Result<std::fs::File> {
        let path = match self {
            Content::Disk(path) => path,
            Content::Shared(file) => return (file.open)(),
        };
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        // Something else may have taken the file's place since the scan. Opening
        // a pipe would wait until another program writes to it.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::other("it isn't a regular file any more"));
        }
        Ok(file)
    }
}

struct Manifest {
    offer: Offer,
    files: Vec<ScanFile>,
    skipped: Vec<SkippedFile>,
}

/// How a transfer attempt ended, before it is written into the UI record.
enum Outcome {
    Cancelled,
    Declined,
    Failed(String),
}

impl From<String> for Outcome {
    fn from(message: String) -> Self {
        Outcome::Failed(message)
    }
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

/// Short, human explanation for a file that can't be read.
fn read_problem(error: &std::io::Error) -> String {
    match (error.raw_os_error(), error.kind()) {
        #[cfg(windows)]
        (Some(32 | 33), _) => "It's open in another program.".to_string(),
        (_, ErrorKind::PermissionDenied) => "You don't have permission to read it.".to_string(),
        (_, ErrorKind::NotFound) => "It was moved or deleted.".to_string(),
        _ => format!("It couldn't be read: {error}"),
    }
}

/// Name for a selected item inside the transfer. Items picked from different
/// folders may share a name, so later ones become "name (2).ext".
fn unique_root_name(name: &str, is_dir: bool, used: &mut HashSet<String>) -> String {
    if used.insert(name.to_lowercase()) {
        return name.to_string();
    }
    let mut number = 2u32;
    loop {
        let candidate = numbered_name(name, is_dir, number);
        if used.insert(candidate.to_lowercase()) {
            return candidate;
        }
        number += 1;
    }
}

/// Folder name for a selected item, including whole drives such as `E:\`.
fn root_name(path: &Path) -> Option<String> {
    if let Some(name) = path.file_name() {
        return name.to_str().map(str::to_string);
    }
    let letters: String = path
        .to_string_lossy()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    (!letters.is_empty()).then(|| format!("Drive {letters}"))
}

struct Scanner {
    files: Vec<ScanFile>,
    entries: Vec<FileEntry>,
    dirs: Vec<String>,
    skipped: Vec<SkippedFile>,
    /// Lower-case relative paths already taken by a file or folder.
    keys: HashSet<String>,
    total: u64,
}

impl Scanner {
    fn skip(&mut self, path: impl Into<String>, reason: impl Into<String>) {
        self.skipped.push(SkippedFile {
            path: path.into(),
            reason: reason.into(),
        });
    }

    /// Validate and reserve a relative path. Returns false if it was skipped.
    fn claim(&mut self, rel: &str) -> bool {
        if let Err(reason) = validate_rel_path(rel) {
            self.skip(rel, reason);
            return false;
        }
        if !self.keys.insert(rel.to_lowercase()) {
            self.skip(rel, "Another item has the same name apart from capital letters.");
            return false;
        }
        true
    }

    fn add_dir(&mut self, rel: &str) -> Result<bool, String> {
        if self.dirs.len() >= MAX_DIRS {
            return Err(format!(
                "This transfer would have too many folders (the limit is {MAX_DIRS}). Send it in smaller parts."
            ));
        }
        if !self.claim(rel) {
            if let Some(skipped) = self.skipped.last_mut() {
                skipped.reason.push_str(" Nothing in this folder was sent.");
            }
            return Ok(false);
        }
        self.dirs.push(rel.to_string());
        Ok(true)
    }

    fn add_file(
        &mut self,
        rel: String,
        content: Content,
        size: u64,
        modified: Option<u64>,
    ) -> Result<(), String> {
        if self.files.len() >= MAX_FILES {
            return Err(format!(
                "This transfer would have too many files (the limit is {MAX_FILES}). Send it in smaller parts."
            ));
        }
        if !self.claim(&rel) {
            return Ok(());
        }
        self.total = self
            .total
            .checked_add(size)
            .filter(|total| *total <= MAX_TOTAL_BYTES)
            .ok_or_else(|| "This transfer is larger than BeamDrop's 16 TB limit.".to_string())?;
        self.entries.push(FileEntry {
            path: rel.clone(),
            size,
            modified,
        });
        self.files.push(ScanFile { rel, content, size });
        Ok(())
    }

    fn add_disk_file(
        &mut self,
        rel: String,
        path: PathBuf,
        metadata: &std::fs::Metadata,
    ) -> Result<(), String> {
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|age| age.as_millis() as u64);
        self.add_file(rel, Content::Disk(path), metadata.len(), modified)
    }

    fn add_shared_file(&mut self, rel: String, file: SharedFile) -> Result<(), String> {
        let (size, modified) = (file.size, file.modified);
        self.add_file(rel, Content::Shared(file), size, modified)
    }

    fn add_shared_folder(
        &mut self,
        root: &str,
        dirs: Vec<String>,
        files: Vec<SharedFile>,
    ) -> Result<(), String> {
        let mut left_out: Vec<String> = Vec::new();
        let inside = |left_out: &[String], rel: &str| {
            left_out.iter().any(|dir| rel.strip_prefix(dir.as_str()).is_some_and(|rest| rest.starts_with('/')))
        };
        let dirs = dirs.iter().map(|dir| format!("{root}/{dir}"));
        for dir in std::iter::once(root.to_string()).chain(dirs) {
            if !inside(&left_out, &dir) && !self.add_dir(&dir)? {
                left_out.push(dir);
            }
        }
        for file in files {
            let rel = format!("{root}/{}", file.path);
            if !inside(&left_out, &rel) {
                self.add_shared_file(rel, file)?;
            }
        }
        Ok(())
    }

    fn walk(
        &mut self,
        root: PathBuf,
        root_rel: String,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        let mut stack: Vec<(PathBuf, String)> = vec![(root, root_rel)];
        while let Some((dir_path, rel_prefix)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err("Cancelled.".to_string());
            }
            let reader = match std::fs::read_dir(&dir_path) {
                Ok(reader) => reader,
                Err(error) => {
                    self.skip(rel_prefix, read_problem(&error));
                    continue;
                }
            };
            for entry in reader {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        self.skip(rel_prefix.clone(), read_problem(&error));
                        break;
                    }
                };
                let name_os = entry.file_name();
                let Some(name) = name_os.to_str() else {
                    self.skip(
                        format!("{rel_prefix}/{}", name_os.to_string_lossy()),
                        "Its name has characters that can't be sent.",
                    );
                    continue;
                };
                // Windows' own per-drive folders are never the user's files.
                if name.eq_ignore_ascii_case("System Volume Information")
                    || name.eq_ignore_ascii_case("$RECYCLE.BIN")
                {
                    continue;
                }
                let rel = format!("{rel_prefix}/{name}");
                // On Windows this is served from the directory listing itself.
                let metadata = match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        self.skip(rel, read_problem(&error));
                        continue;
                    }
                };
                // Symlinks inside folders are skipped so a link can never
                // pull in files from outside the selected folder or loop.
                if metadata.file_type().is_symlink() {
                    // Windows keeps hidden links to its old folder names in
                    // Documents. Listing those would only confuse people.
                    if !cfg!(windows) {
                        self.skip(rel, "Links aren't sent.");
                    }
                    continue;
                }
                if metadata.is_dir() {
                    if self.add_dir(&rel)? {
                        stack.push((entry.path(), rel));
                    }
                } else if metadata.is_file() {
                    self.add_disk_file(rel, entry.path(), &metadata)?;
                } else {
                    self.skip(rel, "It isn't a regular file or folder.");
                }
            }
        }
        Ok(())
    }
}

/// Walk the selected files/folders and build a validated offer manifest.
/// Runs on a blocking thread because it does synchronous disk I/O.
fn build_manifest(
    items: Vec<SendItem>,
    sender_name: &str,
    transfer_id: &str,
    cancel: &CancellationToken,
) -> Result<Manifest, String> {
    let mut scan = Scanner {
        files: Vec::new(),
        entries: Vec::new(),
        dirs: Vec::new(),
        skipped: Vec::new(),
        keys: HashSet::new(),
        total: 0,
    };
    let mut root_names: HashSet<String> = HashSet::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for item in items {
        if cancel.is_cancelled() {
            return Err("Cancelled.".to_string());
        }
        let path = match item {
            SendItem::Path(path) => path,
            SendItem::File(file) => {
                let rel = unique_root_name(&file.path, false, &mut root_names);
                scan.add_shared_file(rel, file)?;
                continue;
            }
            SendItem::Folder { name, dirs, files } => {
                let root = unique_root_name(&name, true, &mut root_names);
                scan.add_shared_folder(&root, dirs, files)?;
                continue;
            }
        };
        // The same item picked twice is sent once.
        if !seen.insert(path.clone()) {
            continue;
        }
        let shown = path.display().to_string();
        let Some(name) = root_name(&path) else {
            scan.skip(shown, "Its name has characters that can't be sent.");
            continue;
        };
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                scan.skip(shown, read_problem(&error));
                continue;
            }
        };
        if metadata.is_dir() {
            let rel = unique_root_name(&name, true, &mut root_names);
            if scan.add_dir(&rel)? {
                scan.walk(path, rel, cancel)?;
            }
        } else if metadata.is_file() {
            let rel = unique_root_name(&name, false, &mut root_names);
            scan.add_disk_file(rel, path, &metadata)?;
        } else {
            scan.skip(shown, "It isn't a regular file or folder.");
        }
    }

    let Scanner {
        files,
        entries,
        mut dirs,
        skipped,
        total,
        ..
    } = scan;
    if files.is_empty() && dirs.is_empty() {
        return Err(match skipped.first() {
            Some(first) => format!("Nothing could be sent. \"{}\": {}", first.path, first.reason),
            None => "The selected items contain no files to send.".to_string(),
        });
    }

    let mut paired: Vec<(String, ScanFile, FileEntry)> = files
        .into_iter()
        .zip(entries)
        .map(|(file, entry)| (file.rel.to_lowercase(), file, entry))
        .collect();
    paired.sort_by(|a, b| a.0.cmp(&b.0));
    let (files, entries): (Vec<ScanFile>, Vec<FileEntry>) = paired
        .into_iter()
        .map(|(_, file, entry)| (file, entry))
        .unzip();
    dirs.sort();

    let offer = Offer {
        version: PROTOCOL_VERSION,
        transfer_id: transfer_id.to_string(),
        sender_name: sender_name.to_string(),
        files: entries,
        dirs,
        total_bytes: total,
        skipped_count: skipped.len(),
        skipped: skipped
            .iter()
            .take(MAX_LISTED_SKIPS)
            .map(|file| SkippedEntry {
                path: file.path.clone(),
                reason: file.reason.clone(),
            })
            .collect(),
    };
    // Run the exact validation the receiver will run, so problems are
    // reported here with clear wording.
    validate_offer(&offer)?;
    Ok(Manifest {
        offer,
        files,
        skipped,
    })
}

// ---------------------------------------------------------------------------
// Reading ahead
// ---------------------------------------------------------------------------

/// What the disk thread hands to the network side, strictly in file order.
/// Every file ends with exactly one `End` or `Skip`.
enum ReadEvent {
    Data(Vec<u8>),
    End([u8; 32]),
    Skip(String),
}

/// The network side went away, so reading should stop.
struct Closed;

/// Read and hash every file on one blocking thread. Reading ahead keeps the
/// network busy across thousands of small documents.
fn read_files(files: &[ScanFile], events: &mpsc::Sender<ReadEvent>) {
    for file in files {
        let event = match read_one(file, events) {
            Ok(Ok(hash)) => ReadEvent::End(hash),
            Ok(Err(reason)) => ReadEvent::Skip(reason),
            Err(Closed) => return,
        };
        if events.blocking_send(event).is_err() {
            return;
        }
    }
}

fn read_one(
    file: &ScanFile,
    events: &mpsc::Sender<ReadEvent>,
) -> Result<Result<[u8; 32], String>, Closed> {
    const CHANGED: &str = "It changed while it was being sent.";
    let mut handle = match file.content.open() {
        Ok(handle) => handle,
        Err(error) => return Ok(Err(read_problem(&error))),
    };
    let modified = |handle: &std::fs::File| handle.metadata().and_then(|data| data.modified()).ok();
    let before = modified(&handle);
    let mut hasher = blake3::Hasher::new();
    let mut remaining = file.size;
    while remaining > 0 {
        let mut block = vec![0u8; remaining.min(READ_BLOCK as u64) as usize];
        match handle.read_exact(&mut block) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
                return Ok(Err(CHANGED.to_string()))
            }
            Err(error) => return Ok(Err(read_problem(&error))),
        }
        hasher.update(&block);
        remaining -= block.len() as u64;
        events
            .blocking_send(ReadEvent::Data(block))
            .map_err(|_| Closed)?;
    }
    // The file must end exactly where the offer said it would. The checksum only
    // covers what was read, so it can't tell that half of it is a newer version.
    match handle.read(&mut [0u8; 1]) {
        Ok(0) if modified(&handle) == before => Ok(Ok(*hasher.finalize().as_bytes())),
        Ok(_) => Ok(Err(CHANGED.to_string())),
        Err(error) => Ok(Err(read_problem(&error))),
    }
}

/// Wait for the disk thread. A slow disk or an online-only cloud file can take
/// minutes, so keep telling the receiver that this side is still alive.
async fn next_event(
    events: &mut mpsc::Receiver<ReadEvent>,
    channel: &mut SecureChannel,
    cancel: &CancellationToken,
    peer_name: &str,
) -> Result<ReadEvent, Outcome> {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Outcome::Cancelled),
            event = events.recv() => return event.ok_or_else(|| {
                Outcome::Failed("Reading the selected files stopped unexpectedly.".to_string())
            }),
            _ = tokio::time::sleep(PING_INTERVAL) => {}
        }
        check_remote_control(channel, peer_name).await?;
        send_frame_reliable(channel, FRAME_PING, &[], cancel, peer_name).await?;
    }
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

pub(super) async fn run_send_task(
    inner: Arc<Inner>,
    transfer_id: String,
    peer: PeerRecord,
    items: Vec<SendItem>,
    cancel: CancellationToken,
) {
    let _awake = crate::platform::KeepAwake::new();
    let outcome = send_transfer(&inner, &transfer_id, &peer, items, &cancel).await;
    match outcome {
        Ok(()) => inner.finalize_transfer(&transfer_id, TransferStatus::Completed, None),
        Err(Outcome::Cancelled) => {
            inner.finalize_transfer(&transfer_id, TransferStatus::Cancelled, None)
        }
        Err(Outcome::Declined) => {
            inner.finalize_transfer(&transfer_id, TransferStatus::Declined, None)
        }
        Err(Outcome::Failed(message)) => {
            inner.finalize_transfer(&transfer_id, TransferStatus::Failed, Some(message))
        }
    }
}

async fn send_transfer(
    inner: &Arc<Inner>,
    transfer_id: &str,
    peer: &PeerRecord,
    items: Vec<SendItem>,
    cancel: &CancellationToken,
) -> Result<(), Outcome> {
    let (sender_name, key) = {
        let local = inner.local_read();
        (local.name.clone(), local.key.clone())
    };

    // 1. Build the manifest off the async worker threads.
    let mut manifest = {
        let name = sender_name.clone();
        let tid = transfer_id.to_string();
        let scan_cancel = cancel.clone();
        let join =
            tokio::task::spawn_blocking(move || build_manifest(items, &name, &tid, &scan_cancel));
        let scanned = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Outcome::Cancelled),
            res = join => res.map_err(|e| Outcome::Failed(format!("Couldn't read the selected items: {e}")))?,
        };
        scanned.map_err(Outcome::Failed)?
    };
    if cancel.is_cancelled() {
        return Err(Outcome::Cancelled);
    }

    {
        let first_file = manifest.offer.files.first().map(|file| file.path.clone());
        let skipped = std::mem::take(&mut manifest.skipped);
        inner.with_transfer(transfer_id, |record| {
            record.total_bytes = manifest.offer.total_bytes;
            record.files_count = manifest.files.len() + skipped.len();
            record.current_file = first_file;
            for file in skipped {
                record.add_skipped(file);
            }
        });
        inner.publish();
    }

    // 2. Connect.
    inner.with_transfer(transfer_id, |record| record.status = TransferStatus::Connecting);
    inner.publish();
    let address = SocketAddr::new(peer.address, peer.port);
    let stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Outcome::Cancelled),
        res = timeout(CONNECT_TIMEOUT, TcpStream::connect(address)) => match res {
            Err(_) => {
                return Err(Outcome::Failed(format!(
                    "Timed out connecting to {} at {address}. Make sure both devices are on the same Wi-Fi and that BeamDrop is open on the other device.",
                    peer.name
                )))
            }
            Ok(Err(error)) => {
                return Err(Outcome::Failed(describe_connect_error(&error, &peer.name, address)))
            }
            Ok(Ok(stream)) => stream,
        }
    };
    let _ = stream.set_nodelay(true);
    detect_dead_peer(&stream);

    // 3. Noise XX handshake. Discovery peers are pinned to the static key they
    //    advertised; manual peers have no advertised key to pin to.
    let expected = peer.public_key.clone();
    let mut channel = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Outcome::Cancelled),
        res = SecureChannel::initiator(stream, &key, expected.as_deref(), HANDSHAKE_TIMEOUT) => match res {
            Ok(channel) => channel,
            Err(SecurityError::Timeout) => {
                return Err(Outcome::Failed(format!(
                    "{} didn't answer with a BeamDrop secure handshake in time. Make sure the address and port belong to BeamDrop on the other device.",
                    peer.name
                )))
            }
            Err(error) => return Err(Outcome::Failed(describe_net_error(&error, &peer.name))),
        }
    };

    // 4. Everything after the handshake. Failures are reported to the receiver
    //    as an ERROR frame, cancellations as a CANCEL frame, so both sides agree
    //    on what happened.
    let result = send_after_handshake(
        inner,
        transfer_id,
        &mut channel,
        manifest,
        &sender_name,
        peer,
        cancel,
    )
    .await;
    match &result {
        Err(Outcome::Failed(message)) => send_error_best_effort(&mut channel, message).await,
        // The user sees the cancel at once, however long it takes to arrive.
        Err(Outcome::Cancelled) => {
            tokio::spawn(async move { send_cancel_best_effort(&mut channel).await });
        }
        _ => {}
    }
    result
}

async fn send_after_handshake(
    inner: &Arc<Inner>,
    transfer_id: &str,
    channel: &mut SecureChannel,
    manifest: Manifest,
    sender_name: &str,
    peer: &PeerRecord,
    cancel: &CancellationToken,
) -> Result<(), Outcome> {
    let peer_name = peer.name.as_str();

    // --- Hello exchange -----------------------------------------------------
    let hello = ServerHello {
        version: PROTOCOL_VERSION,
        name: sender_name.to_string(),
        platform: platform_name().to_string(),
    };
    send_json_frame_timeout(channel, FRAME_SERVER_HELLO, &hello, HELLO_TIMEOUT)
        .await
        .map_err(|error| Outcome::Failed(describe_net_error(&error, peer_name)))?;

    let hello_reply = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Outcome::Cancelled),
        res = recv_frame_timeout(channel, HELLO_TIMEOUT) => res,
    };
    let (kind, payload) = match hello_reply {
        Ok(frame) => frame,
        Err(error) => return Err(Outcome::Failed(describe_net_error(&error, peer_name))),
    };
    match kind {
        FRAME_SERVER_HELLO => {
            let remote: ServerHello = decode_json(kind, &payload).map_err(Outcome::Failed)?;
            if remote.version != PROTOCOL_VERSION {
                return Err(Outcome::Failed(format!(
                    "{peer_name} is using a different version of BeamDrop. Install the same version on both devices and try again."
                )));
            }
            if let Ok(remote_name) = normalize_device_name(&remote.name) {
                let remote_platform = normalize_platform(&remote.platform);
                if peer.is_manual {
                    update_manual_identity(inner, &peer.id, &remote_name, remote_platform);
                }
                if remote_name != peer.name {
                    inner.with_transfer(transfer_id, |record| {
                        record.peer_name = remote_name;
                    });
                    inner.publish();
                }
            }
        }
        FRAME_ERROR => return Err(Outcome::Failed(remote_error(peer_name, &payload))),
        _ => {
            return Err(Outcome::Failed(
                "The other device didn't reply like a BeamDrop app. Check the address and try again."
                    .to_string(),
            ))
        }
    }

    // --- Offer ---------------------------------------------------------------
    let Manifest { offer, files, .. } = manifest;
    let offer_bytes = serde_json::to_vec(&offer)
        .map_err(|e| Outcome::Failed(format!("Couldn't encode the file list: {e}")))?;
    drop(offer);
    if offer_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Outcome::Failed(
            "This transfer has too many files with long names to send at once. Send it in smaller parts."
                .to_string(),
        ));
    }
    let chunk_count = offer_bytes.chunks(OFFER_CHUNK_SIZE).len();
    for (index, chunk) in offer_bytes.chunks(OFFER_CHUNK_SIZE).enumerate() {
        if cancel.is_cancelled() {
            return Err(Outcome::Cancelled);
        }
        let mut payload = Vec::with_capacity(chunk.len() + 1);
        payload.push(if index + 1 == chunk_count { 1u8 } else { 0u8 });
        payload.extend_from_slice(chunk);
        send_frame_reliable(channel, FRAME_OFFER_CHUNK, &payload, cancel, peer_name).await?;
    }
    drop(offer_bytes);

    inner.with_transfer(transfer_id, |record| {
        record.status = TransferStatus::Waiting;
    });
    inner.publish();

    // --- Wait for the receiver's decision -------------------------------------
    let decision_reply = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Outcome::Cancelled),
        res = recv_frame_timeout(channel, OFFER_DECISION_TIMEOUT + DECISION_GRACE) => res,
    };
    let no_answer = || {
        Outcome::Failed(format!(
            "{peer_name} didn't answer within {} minutes, so the offer was withdrawn.",
            OFFER_DECISION_TIMEOUT.as_secs() / 60
        ))
    };
    let (kind, payload) = match decision_reply {
        Ok(frame) => frame,
        Err(SecurityError::Timeout) => return Err(no_answer()),
        Err(error) => return Err(Outcome::Failed(describe_net_error(&error, peer_name))),
    };
    let decision: Decision = match kind {
        FRAME_DECISION => decode_json(kind, &payload).map_err(Outcome::Failed)?,
        FRAME_ERROR => return Err(Outcome::Failed(remote_error(peer_name, &payload))),
        FRAME_CANCEL => return Err(Outcome::Cancelled),
        _ => {
            return Err(Outcome::Failed(
                "The other device sent an unexpected reply to the transfer offer.".to_string(),
            ))
        }
    };
    if !decision.accepted {
        // Only an expired offer carries a reason; a person pressing Decline doesn't.
        return Err(if decision.reason.is_some() {
            no_answer()
        } else {
            Outcome::Declined
        });
    }

    // --- Stream files ---------------------------------------------------------
    inner.with_transfer(transfer_id, |record| {
        record.status = TransferStatus::Transferring;
        record.started_at = Some(now_ms());
        record.sample_time = Some(Instant::now());
        record.sample_bytes = 0;
    });
    inner.publish();

    let files = Arc::new(files);
    let (events_tx, mut events) = mpsc::channel::<ReadEvent>(READ_AHEAD_BLOCKS);
    {
        // Ends by itself when `events` is dropped, on success and failure alike.
        let files = files.clone();
        tokio::task::spawn_blocking(move || read_files(&files, &events_tx));
    }

    let mut bytes_transferred: u64 = 0;
    let mut delivered: usize = 0;
    for file in files.iter() {
        inner.with_transfer(transfer_id, |record| {
            record.current_file = Some(file.rel.clone());
        });
        let mut sent_for_file: u64 = 0;
        loop {
            match next_event(&mut events, channel, cancel, peer_name).await? {
                ReadEvent::Data(block) => {
                    for chunk in block.chunks(DATA_CHUNK_SIZE) {
                        if cancel.is_cancelled() {
                            return Err(Outcome::Cancelled);
                        }
                        // The receiver may cancel or fail in the middle of a
                        // large file. Its CANCEL/ERROR frame can only be read
                        // here, between our own sends.
                        check_remote_control(channel, peer_name).await?;
                        send_frame_reliable(channel, FRAME_DATA, chunk, cancel, peer_name).await?;
                        sent_for_file += chunk.len() as u64;
                        bytes_transferred += chunk.len() as u64;
                        inner.update_progress(transfer_id, bytes_transferred, None, false);
                    }
                }
                ReadEvent::End(hash) => {
                    check_remote_control(channel, peer_name).await?;
                    send_frame_reliable(channel, FRAME_FILE_END, &hash, cancel, peer_name).await?;
                    delivered += 1;
                    inner.file_done(transfer_id, bytes_transferred);
                    break;
                }
                ReadEvent::Skip(reason) => {
                    check_remote_control(channel, peer_name).await?;
                    let text = truncate_error(&reason);
                    send_frame_reliable(
                        channel,
                        FRAME_FILE_SKIP,
                        text.as_bytes(),
                        cancel,
                        peer_name,
                    )
                    .await?;
                    bytes_transferred -= sent_for_file;
                    inner.file_skipped(transfer_id, &file.rel, reason, file.size, bytes_transferred);
                    break;
                }
            }
        }
    }

    if cancel.is_cancelled() {
        return Err(Outcome::Cancelled);
    }
    if delivered == 0 && !files.is_empty() {
        return Err(Outcome::Failed(
            "None of the selected files could be read, so nothing was sent.".to_string(),
        ));
    }
    check_remote_control(channel, peer_name).await?;

    // --- Wait for final verification -------------------------------------------
    // Progress is only reported a few times per second. The last report has to
    // go out, or the wait for the receiver looks like a transfer that is stuck.
    inner.publish();
    // A CANCEL sent from here on would only be read after COMPLETE, when the
    // receiver already has every file. So its answer decides how this ended;
    // pressing Cancel only shortens the wait for it.
    if let Err(error) = send_frame_timeout(channel, FRAME_COMPLETE, &[], WRITE_TIMEOUT).await {
        return Err(send_failure_outcome(channel, &error, peer_name).await);
    }
    // Thousands of small files fit into the network buffers, so the receiver may
    // have most of them still to save.
    let confirm_timeout = ACK_TIMEOUT + ACK_TIME_PER_FILE * files.len() as u32;
    let final_reply = tokio::select! {
        biased;
        res = recv_frame_timeout(channel, confirm_timeout) => res,
        _ = async {
            cancel.cancelled().await;
            tokio::time::sleep(LATE_CANCEL_WAIT).await;
        } => Err(SecurityError::Timeout),
    };
    let (kind, payload) = match final_reply {
        Ok(frame) => frame,
        Err(SecurityError::Timeout) => {
            return Err(Outcome::Failed(format!(
                "{peer_name} didn't confirm the transfer in time. The files may not have been saved."
            )))
        }
        Err(SecurityError::Io(io))
            if matches!(
                io.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            ) =>
        {
            return Err(Outcome::Failed(format!(
                "{peer_name} closed the connection before confirming the transfer. The files may not have been saved."
            )));
        }
        Err(error) => return Err(Outcome::Failed(describe_net_error(&error, peer_name))),
    };
    match kind {
        FRAME_ACK => {
            let ack: Ack = decode_json(kind, &payload).map_err(Outcome::Failed)?;
            if ack.ok {
                Ok(())
            } else {
                Err(Outcome::Failed(ack.error.unwrap_or_else(|| {
                    format!("{peer_name} couldn't save the files.")
                })))
            }
        }
        FRAME_ERROR => Err(Outcome::Failed(remote_error(peer_name, &payload))),
        FRAME_CANCEL => Err(Outcome::Cancelled),
        _ => Err(Outcome::Failed(
            "The other device sent an unexpected message at the end of the transfer.".to_string(),
        )),
    }
}

/// While we are streaming DATA frames the receiver normally sends nothing, so
/// any bytes waiting in our receive buffer are an urgent control frame: CANCEL
/// when the user on the other laptop pressed Cancel, or ERROR when it failed
/// (for example the disk is full). Handle it right away instead of pushing more
/// data at a peer that has stopped listening.
async fn check_remote_control(
    channel: &mut SecureChannel,
    peer_name: &str,
) -> Result<(), Outcome> {
    if !channel.peer_has_data() {
        return Ok(());
    }
    match recv_frame_timeout(channel, Duration::from_secs(5)).await {
        Ok((FRAME_CANCEL, _)) => Err(Outcome::Cancelled),
        Ok((FRAME_ERROR, payload)) => Err(Outcome::Failed(remote_error(peer_name, &payload))),
        Ok(_) => Err(Outcome::Failed(
            "The other device sent an unexpected message during the transfer.".to_string(),
        )),
        Err(error) => Err(Outcome::Failed(describe_net_error(&error, peer_name))),
    }
}

/// Send one frame and wait for it to be handed to the network, or stop at once
/// when the user cancels. The CANCEL frame then follows whatever was left of
/// this one.
async fn send_frame_reliable(
    channel: &mut SecureChannel,
    kind: u8,
    payload: &[u8],
    cancel: &CancellationToken,
    peer_name: &str,
) -> Result<(), Outcome> {
    let result = tokio::select! {
        biased;
        result = send_frame_timeout(channel, kind, payload, WRITE_TIMEOUT) => result,
        _ = cancel.cancelled() => return Err(Outcome::Cancelled),
    };
    match result {
        Ok(()) => Ok(()),
        Err(_) if cancel.is_cancelled() => Err(Outcome::Cancelled),
        Err(SecurityError::Timeout) => Err(Outcome::Failed(format!(
            "Sending to {peer_name} stalled, so the transfer was stopped."
        ))),
        Err(error) => Err(send_failure_outcome(channel, &error, peer_name).await),
    }
}

/// After a failed send, a receiver that cancelled or hit an error usually has a
/// CANCEL/ERROR frame waiting in our receive buffer. Prefer its explanation.
async fn send_failure_outcome(
    channel: &mut SecureChannel,
    error: &SecurityError,
    peer_name: &str,
) -> Outcome {
    if matches!(error, SecurityError::Io(_)) {
        if let Ok((kind, payload)) = recv_frame_timeout(channel, Duration::from_millis(500)).await {
            match kind {
                FRAME_CANCEL => return Outcome::Cancelled,
                FRAME_ERROR => return Outcome::Failed(remote_error(peer_name, &payload)),
                _ => {}
            }
        }
    }
    Outcome::Failed(describe_net_error(error, peer_name))
}

fn update_manual_identity(inner: &Inner, peer_id: &str, name: &str, platform: &str) {
    let changed = {
        let mut manual = inner
            .manual_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match manual.get_mut(peer_id) {
            Some(record) if record.name != name || record.platform != platform => {
                record.name = name.to_string();
                record.platform = platform.to_string();
                true
            }
            _ => false,
        }
    };
    if changed {
        inner.publish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("beamdrop-scan-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn scan(paths: Vec<PathBuf>) -> Result<Manifest, String> {
        let paths = paths.into_iter().map(SendItem::Path).collect();
        let id = Uuid::new_v4().to_string();
        build_manifest(paths, "Alice", &id, &CancellationToken::new())
    }

    fn sent_paths(manifest: &Manifest) -> Vec<&str> {
        manifest.offer.files.iter().map(|f| f.path.as_str()).collect()
    }

    #[test]
    fn scans_nested_folder_with_hidden_and_empty_dirs() {
        let root = temp_dir("nested");
        let project = root.join("Project");
        fs::create_dir_all(project.join("src").join("deep")).unwrap();
        fs::create_dir_all(project.join("empty")).unwrap();
        fs::write(project.join("readme.txt"), b"hello").unwrap();
        fs::write(project.join(".hidden"), b"1234").unwrap();
        fs::write(project.join("src").join("main.rs"), b"fn main() {}").unwrap();
        fs::write(project.join("src").join("deep").join("x.bin"), [0u8; 10]).unwrap();

        let manifest = scan(vec![project.clone()]).unwrap();
        assert_eq!(
            sent_paths(&manifest),
            vec![
                "Project/.hidden",
                "Project/readme.txt",
                "Project/src/deep/x.bin",
                "Project/src/main.rs"
            ]
        );
        assert_eq!(manifest.offer.total_bytes, 4 + 5 + 10 + 12);
        assert!(manifest.offer.files.iter().all(|f| f.modified.is_some()));
        let dirs = &manifest.offer.dirs;
        assert!(dirs.contains(&"Project".to_string()));
        assert!(dirs.contains(&"Project/src".to_string()));
        assert!(dirs.contains(&"Project/src/deep".to_string()));
        assert!(dirs.contains(&"Project/empty".to_string()));
        assert_eq!(manifest.offer.sender_name, "Alice");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn same_names_from_different_folders_are_numbered() {
        let root = temp_dir("dupes");
        for name in ["a", "b", "c"] {
            fs::create_dir_all(root.join(name).join("Docs")).unwrap();
            fs::write(root.join(name).join("report.tar.gz"), name).unwrap();
        }
        let manifest = scan(vec![
            root.join("a").join("report.tar.gz"),
            root.join("b").join("report.tar.gz"),
            root.join("c").join("report.tar.gz"),
            // Picking the very same file again must not send it twice.
            root.join("a").join("report.tar.gz"),
            root.join("a").join("Docs"),
            root.join("b").join("Docs"),
        ])
        .unwrap();
        assert_eq!(
            sent_paths(&manifest),
            vec!["report.tar (2).gz", "report.tar (3).gz", "report.tar.gz"]
        );
        assert_eq!(manifest.offer.dirs, vec!["Docs", "Docs (2)"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_items_are_skipped_and_the_rest_is_sent() {
        let root = temp_dir("missing");
        fs::write(root.join("here.txt"), b"x").unwrap();
        let manifest = scan(vec![root.join("gone.txt"), root.join("here.txt")]).unwrap();
        assert_eq!(sent_paths(&manifest), vec!["here.txt"]);
        assert_eq!(manifest.skipped.len(), 1);
        // With nothing left to send, the reason is reported.
        let error = scan(vec![root.join("gone.txt")]).err().unwrap();
        assert!(error.contains("gone.txt"), "{error}");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn whole_drives_get_a_folder_name() {
        assert_eq!(root_name(Path::new("E:\\")).unwrap(), "Drive E");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_names_windows_cannot_store() {
        let root = temp_dir("reserved");
        let bad = root.join("notes:stream.txt");
        // ':' is allowed in Unix filenames but not in the transfer protocol.
        fs::write(&bad, b"x").unwrap();
        assert!(scan(vec![bad]).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sends_several_selected_items_together() {
        let root = temp_dir("multi");
        let folder = root.join("Docs");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.txt"), b"aaa").unwrap();
        let single = root.join("photo.jpg");
        fs::write(&single, b"jpeg").unwrap();

        let manifest = scan(vec![folder, single]).unwrap();
        assert_eq!(sent_paths(&manifest), vec!["Docs/a.txt", "photo.jpg"]);
        assert_eq!(manifest.offer.total_bytes, 7);
        fs::remove_dir_all(root).unwrap();
    }
}
