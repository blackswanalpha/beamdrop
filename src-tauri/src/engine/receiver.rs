//! Incoming transfers: accept an encrypted connection, present the offer to the
//! user, then receive, verify, and save the files.

use super::wire::*;
use super::*;
use crate::crypto::{SecureChannel, SecurityError};
use crate::protocol::*;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const OFFER_PREVIEW_FILES: usize = 50;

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
    let batch = match create_batch_dir(&inner, &from_name, total_bytes).await {
        Ok(batch) => batch,
        Err(message) => {
            send_error_best_effort(&mut channel, &message).await;
            drain(&mut channel).await;
            inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(message));
            return;
        }
    };
    inner.with_transfer(&record_id, |record| {
        record.save_path = Some(batch.to_string_lossy().to_string());
        record.current_file = offer.files.first().map(|file| file.path.clone());
    });

    // Partial downloads live in a random hidden subfolder so their names can
    // never collide with real files from the offer.
    let tmp_dir = batch.join(format!(".beamdrop-{}", Uuid::new_v4().simple()));
    if let Err(message) = prepare_batch(&batch, &tmp_dir, &validated).await {
        send_error_best_effort(&mut channel, &message).await;
        remove_dir(&batch).await;
        inner.with_transfer(&record_id, |record| record.save_path = None);
        inner.finalize_transfer(&record_id, TransferStatus::Failed, Some(message));
        return;
    }
    let accepted_message = Decision { accepted: true, reason: None };
    if send_json_frame_timeout(&mut channel, FRAME_DECISION, &accepted_message, CONTROL_TIMEOUT)
        .await
        .is_err()
    {
        remove_dir(&batch).await;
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
        &batch,
        &tmp_dir,
        &cancel,
        &from_name,
    )
    .await;

    match end {
        ReceiveEnd::Completed => {
            remove_dir(&tmp_dir).await;
            let ack = Ack { ok: true, error: None };
            let _ = send_json_frame_timeout(&mut channel, FRAME_ACK, &ack, CONTROL_TIMEOUT).await;
            inner.finalize_transfer(&record_id, TransferStatus::Completed, None);
        }
        ReceiveEnd::Cancelled { notify_peer } => {
            if notify_peer {
                send_cancel_best_effort(&mut channel).await;
                drain(&mut channel).await;
            }
            remove_dir(&batch).await;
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
                remove_dir(&tmp_dir).await;
                format!("{message} {saved} of {files_count} files arrived intact and were kept.")
            } else {
                remove_dir(&batch).await;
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

/// Pick a fresh per-transfer folder inside the configured download directory.
async fn create_batch_dir(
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
    let stamp = crate::platform::local_stamp().unwrap_or_else(utc_stamp);
    let stem = format!("{}-{stamp}", sanitize_folder_component(sender_name));
    for attempt in 0..100u32 {
        let name = if attempt == 0 {
            stem.clone()
        } else {
            format!("{stem}-{}", attempt + 1)
        };
        let candidate = base.join(name);
        match fs::create_dir(&candidate).await {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "BeamDrop couldn't create a save folder inside \"{}\": {error}",
                    base.display()
                ))
            }
        }
    }
    Err("BeamDrop couldn't find an available folder name to save into.".to_string())
}

async fn prepare_batch(batch: &Path, tmp_dir: &Path, validated: &ValidatedOffer) -> Result<(), String> {
    // Listed folders plus every file's parent, in case the sender left one out.
    let mut seen: HashSet<&Path> = HashSet::new();
    let folders: Vec<PathBuf> = validated
        .dirs
        .iter()
        .map(PathBuf::as_path)
        .chain(validated.files.iter().filter_map(|file| file.rel.parent()))
        .filter(|dir| !dir.as_os_str().is_empty() && seen.insert(dir))
        .map(Path::to_path_buf)
        .collect();
    let (batch, tmp_dir) = (batch.to_path_buf(), tmp_dir.to_path_buf());
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir(&tmp_dir)
            .map_err(|error| format!("BeamDrop couldn't prepare the save folder: {error}"))?;
        for dir in folders {
            std::fs::create_dir_all(batch.join(&dir)).map_err(|error| {
                format!(
                    "BeamDrop couldn't create the folder \"{}\": {error}",
                    dir.to_string_lossy().replace('\\', "/")
                )
            })?;
        }
        Ok(())
    })
    .await
    .map_err(|error| format!("BeamDrop couldn't prepare the save folder: {error}"))?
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
    batch: &Path,
    tmp_dir: &Path,
    cancel: &CancellationToken,
    peer_name: &str,
) -> ReceiveEnd {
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
                    match open_part_file(tmp_dir, file_index).await {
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
                    None => match open_part_file(tmp_dir, file_index).await {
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
                let final_path = batch.join(&expected.rel);
                if let Err(error) = move_into_place(&part_path, &final_path).await {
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

/// Format the current UTC time as `YYYYMMDD-HHMMSS` for batch folder names.
fn utc_stamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let daytime = seconds.rem_euclid(86_400);
    let (hour, minute, second) = (daytime / 3600, (daytime % 3600) / 60, daytime % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year_base + 1 } else { year_base };
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_has_expected_shape() {
        let stamp = utc_stamp();
        assert_eq!(stamp.len(), 15);
        assert_eq!(&stamp[8..9], "-");
        assert!(stamp.chars().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit()));
    }
}
