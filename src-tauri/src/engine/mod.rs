//! BeamDrop's networking engine.
//!
//! The engine is UI-agnostic: it discovers peers on the local network, accepts
//! encrypted transfer connections, runs outgoing transfers, and calls a state
//! callback whenever the UI-facing snapshot changes.

mod receiver;
mod sender;
mod wire;

use crate::config::Settings;
use crate::crypto::{decode_public_key, StaticKey};
use crate::discovery::{build_packet, parse_packet};
use crate::protocol::*;
use if_addrs::IfAddr;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Timing and limits
// ---------------------------------------------------------------------------

const DISCOVERY_INTERVAL: Duration = Duration::from_secs(2);
/// Announcements are UDP and get lost on a Wi-Fi link that a bulk transfer is
/// saturating, so a laptop stays listed through several missed ones.
const PEER_TTL: Duration = Duration::from_secs(16);
/// How long the address of a laptop counts without an announcement from it.
const ADDRESS_TTL: Duration = Duration::from_secs(6);
/// How long no bytes may move before the speed is shown as zero.
const STALL_AFTER: Duration = Duration::from_secs(3);
/// Laptops listed at once. Anyone on the network can announce made-up ones.
const MAX_PEERS: usize = 256;
const TICK_INTERVAL: Duration = Duration::from_millis(400);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const OFFER_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const OFFER_DECISION_TIMEOUT: Duration = Duration::from_secs(180);
const DATA_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(90);
/// How long an ending connection may take to say goodbye properly.
const CANCEL_GRACE: Duration = Duration::from_secs(2);
const ACK_TIMEOUT: Duration = Duration::from_secs(120);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// Skipped files listed per transfer; the rest are only counted.
const MAX_LISTED_SKIPS: usize = 100;
/// Memory for the file lists of all incoming transfers together. A list arrives
/// before anyone has pressed Accept, so a stranger could otherwise fill it up.
const MAX_OFFER_MEMORY: usize = 2 * MAX_MANIFEST_BYTES;
const MAX_PENDING_OFFERS: usize = 16;
const MAX_CONCURRENT_CONNECTIONS: usize = 48;

// ---------------------------------------------------------------------------
// Snapshot (what the UI renders)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalInfo {
    pub version: String,
    pub id: String,
    pub name: String,
    pub platform: String,
    pub tcp_port: u16,
    pub discovery_port: u16,
    pub addresses: Vec<String>,
    pub direct_address: String,
    pub download_dir: String,
    pub check_updates: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub platform: String,
    pub is_manual: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferFileView {
    pub path: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferView {
    pub id: String,
    pub from_name: String,
    pub from_address: String,
    pub files_count: usize,
    pub dirs_count: usize,
    pub total_bytes: u64,
    pub files: Vec<OfferFileView>,
    pub more_files: usize,
}

/// A file that couldn't be sent, and why.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferView {
    pub id: String,
    pub direction: String,
    pub peer_name: String,
    pub status: String,
    pub total_bytes: u64,
    pub bytes_transferred: u64,
    pub files_count: usize,
    pub files_done: usize,
    pub skipped_count: usize,
    pub skipped: Vec<SkippedFile>,
    pub can_retry: bool,
    pub current_file: Option<String>,
    pub speed_bps: f64,
    pub error: Option<String>,
    pub save_path: Option<String>,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    /// Increases with every snapshot. The UI ignores one that is older than what
    /// it already shows, because command replies and events can overtake each other.
    pub revision: u64,
    pub local: LocalInfo,
    pub peers: Vec<PeerView>,
    pub offers: Vec<OfferView>,
    pub transfers: Vec<TransferView>,
    pub warning: Option<String>,
}

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "linux"
    }
}

pub(crate) struct LocalState {
    id: String,
    name: String,
    platform: String,
    tcp_port: u16,
    discovery_port: u16,
    addresses: Vec<String>,
    direct_address: String,
    download_dir: PathBuf,
    check_updates: bool,
    key: Arc<StaticKey>,
    warning: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct PeerRecord {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) address: IpAddr,
    pub(crate) port: u16,
    pub(crate) platform: String,
    pub(crate) public_key: Option<Vec<u8>>,
    pub(crate) is_manual: bool,
    pub(crate) last_seen: Instant,
    /// When it was last heard at `address`. It may announce itself on several.
    pub(crate) address_seen: Instant,
}

pub(crate) struct PendingOffer {
    pub(crate) id: String,
    pub(crate) from_name: String,
    pub(crate) from_address: String,
    pub(crate) files_count: usize,
    pub(crate) dirs_count: usize,
    pub(crate) total_bytes: u64,
    pub(crate) preview: Vec<OfferFileView>,
    pub(crate) created_at: u64,
    pub(crate) accepted: oneshot::Sender<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Send,
    Receive,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Direction::Send => "send",
            Direction::Receive => "receive",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransferStatus {
    Preparing,
    Connecting,
    Waiting,
    Transferring,
    Completed,
    Declined,
    Cancelled,
    Failed,
}

impl TransferStatus {
    fn as_str(self) -> &'static str {
        match self {
            TransferStatus::Preparing => "preparing",
            TransferStatus::Connecting => "connecting",
            TransferStatus::Waiting => "waiting",
            TransferStatus::Transferring => "transferring",
            TransferStatus::Completed => "completed",
            TransferStatus::Declined => "declined",
            TransferStatus::Cancelled => "cancelled",
            TransferStatus::Failed => "failed",
        }
    }

    fn is_active(self) -> bool {
        matches!(
            self,
            TransferStatus::Preparing
                | TransferStatus::Connecting
                | TransferStatus::Waiting
                | TransferStatus::Transferring
        )
    }
}

/// Something the user chose to send.
#[derive(Clone)]
pub enum SendItem {
    /// A file or folder on this device's disk.
    Path(PathBuf),
    /// A file that another app hands out on request, as Android does.
    File(SharedFile),
    /// A folder that another app hands out, with everything inside it.
    Folder {
        name: String,
        /// Paths below the folder, with `/` between the names.
        dirs: Vec<String>,
        files: Vec<SharedFile>,
    },
}

#[derive(Clone)]
pub struct SharedFile {
    /// The name, or the path below the folder it belongs to.
    pub path: String,
    pub size: u64,
    /// Milliseconds since 1970.
    pub modified: Option<u64>,
    /// Called when it is this file's turn, so thousands of files never have to
    /// be open at once.
    pub open: Arc<dyn Fn() -> std::io::Result<std::fs::File> + Send + Sync>,
}

/// What was sent and to whom, so a transfer that didn't work can be repeated.
#[derive(Clone)]
pub(crate) struct TransferSource {
    pub(crate) peer_id: String,
    pub(crate) items: Vec<SendItem>,
}

#[derive(Clone)]
pub(crate) struct TransferRecord {
    pub(crate) id: String,
    pub(crate) direction: Direction,
    pub(crate) peer_name: String,
    pub(crate) status: TransferStatus,
    pub(crate) total_bytes: u64,
    pub(crate) bytes_transferred: u64,
    pub(crate) files_count: usize,
    pub(crate) files_done: usize,
    pub(crate) skipped_count: usize,
    pub(crate) skipped: Vec<SkippedFile>,
    pub(crate) source: Option<Arc<TransferSource>>,
    pub(crate) current_file: Option<String>,
    pub(crate) speed_bps: f64,
    pub(crate) error: Option<String>,
    pub(crate) save_path: Option<String>,
    pub(crate) created_at: u64,
    pub(crate) started_at: Option<u64>,
    pub(crate) finished_at: Option<u64>,
    // Internal speed sampling (not exposed in the view).
    pub(crate) sample_time: Option<Instant>,
    pub(crate) sample_bytes: u64,
}

impl TransferRecord {
    pub(crate) fn add_skipped(&mut self, file: SkippedFile) {
        self.skipped_count += 1;
        if self.skipped.len() < MAX_LISTED_SKIPS {
            self.skipped.push(file);
        }
    }

    fn new_receive(offer: &PendingOffer) -> Self {
        Self {
            id: offer.id.clone(),
            direction: Direction::Receive,
            peer_name: offer.from_name.clone(),
            status: TransferStatus::Preparing,
            total_bytes: offer.total_bytes,
            bytes_transferred: 0,
            files_count: offer.files_count,
            files_done: 0,
            skipped_count: 0,
            skipped: Vec::new(),
            source: None,
            current_file: None,
            speed_bps: 0.0,
            error: None,
            save_path: None,
            created_at: offer.created_at,
            started_at: None,
            finished_at: None,
            sample_time: None,
            sample_bytes: 0,
        }
    }

    fn can_retry(&self) -> bool {
        self.source.is_some()
            && matches!(
                self.status,
                TransferStatus::Failed | TransferStatus::Declined | TransferStatus::Cancelled
            )
    }

    pub(crate) fn new_send(id: String, peer_name: String, source: TransferSource) -> Self {
        Self {
            id,
            direction: Direction::Send,
            peer_name,
            status: TransferStatus::Preparing,
            total_bytes: 0,
            bytes_transferred: 0,
            files_count: 0,
            files_done: 0,
            skipped_count: 0,
            skipped: Vec::new(),
            source: Some(Arc::new(source)),
            current_file: None,
            speed_bps: 0.0,
            error: None,
            save_path: None,
            created_at: now_ms(),
            started_at: None,
            finished_at: None,
            sample_time: None,
            sample_bytes: 0,
        }
    }
}

pub(crate) struct Inner {
    pub(crate) local: RwLock<LocalState>,
    pub(crate) settings_path: Option<PathBuf>,
    pub(crate) peers: Mutex<HashMap<String, PeerRecord>>,
    pub(crate) manual_peers: Mutex<HashMap<String, PeerRecord>>,
    pub(crate) offers: Mutex<HashMap<String, PendingOffer>>,
    pub(crate) transfers: Mutex<HashMap<String, TransferRecord>>,
    pub(crate) cancels: Mutex<HashMap<String, CancellationToken>>,
    /// Folders named after a sender that BeamDrop itself created since it was
    /// started. Only these may be removed again when they are empty.
    own_folders: Mutex<HashSet<PathBuf>>,
    /// Bytes that all long file lists together may still use.
    pub(crate) offer_memory: Arc<Semaphore>,
    /// Last snapshot revision. Holding the lock while building a snapshot makes
    /// a higher revision always mean newer state.
    revision: Mutex<u64>,
    on_change: Box<dyn Fn(Snapshot) + Send + Sync>,
}

impl Inner {
    fn local_read(&self) -> RwLockReadGuard<'_, LocalState> {
        self.local.read().unwrap_or_else(|e| e.into_inner())
    }

    fn local_write(&self) -> RwLockWriteGuard<'_, LocalState> {
        self.local.write().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn transfers(&self) -> MutexGuard<'_, HashMap<String, TransferRecord>> {
        self.transfers.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn cancels(&self) -> MutexGuard<'_, HashMap<String, CancellationToken>> {
        self.cancels.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn own_folders(&self) -> MutexGuard<'_, HashSet<PathBuf>> {
        self.own_folders.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn offers(&self) -> MutexGuard<'_, HashMap<String, PendingOffer>> {
        self.offers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mutate one transfer record. The lock is released before this returns, so
    /// callers may safely call `publish` afterwards.
    pub(crate) fn with_transfer<R>(
        &self,
        id: &str,
        f: impl FnOnce(&mut TransferRecord) -> R,
    ) -> Option<R> {
        let mut map = self.transfers();
        map.get_mut(id).map(|record| f(record))
    }

    /// Build a snapshot and hand it to the UI callback. Never call this while
    /// holding any of the state locks.
    pub(crate) fn publish(&self) {
        let mut revision = self.revision.lock().unwrap_or_else(|e| e.into_inner());
        *revision += 1;
        let snapshot = self.collect_state(*revision);
        (self.on_change)(snapshot);
    }

    /// Build a snapshot for a command reply. Like `publish`, never call this
    /// while holding any of the state locks.
    fn build_snapshot(&self) -> Snapshot {
        let mut revision = self.revision.lock().unwrap_or_else(|e| e.into_inner());
        *revision += 1;
        self.collect_state(*revision)
    }

    fn collect_state(&self, revision: u64) -> Snapshot {
        let local = self.local_read();
        let local_info = LocalInfo {
            version: crate::config::APP_VERSION.to_string(),
            id: local.id.clone(),
            name: local.name.clone(),
            platform: local.platform.clone(),
            tcp_port: local.tcp_port,
            discovery_port: local.discovery_port,
            addresses: local.addresses.clone(),
            direct_address: local.direct_address.clone(),
            download_dir: local.download_dir.to_string_lossy().to_string(),
            check_updates: local.check_updates,
        };
        let warning = local.warning.clone();
        drop(local);

        let mut peers: Vec<PeerView> = Vec::new();
        let mut discovered_endpoints: HashSet<(IpAddr, u16)> = HashSet::new();
        {
            let discovered = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            for peer in discovered.values() {
                if peer.last_seen.elapsed() > PEER_TTL {
                    continue;
                }
                discovered_endpoints.insert((peer.address, peer.port));
                peers.push(PeerView {
                    id: peer.id.clone(),
                    name: peer.name.clone(),
                    address: peer.address.to_string(),
                    port: peer.port,
                    platform: peer.platform.clone(),
                    is_manual: false,
                });
            }
        }
        {
            let manual = self.manual_peers.lock().unwrap_or_else(|e| e.into_inner());
            for peer in manual.values() {
                if discovered_endpoints.contains(&(peer.address, peer.port)) {
                    continue;
                }
                peers.push(PeerView {
                    id: peer.id.clone(),
                    name: peer.name.clone(),
                    address: peer.address.to_string(),
                    port: peer.port,
                    platform: peer.platform.clone(),
                    is_manual: true,
                });
            }
        }
        peers.sort_by(|a, b| {
            a.is_manual
                .cmp(&b.is_manual)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.address.cmp(&b.address))
                .then_with(|| a.port.cmp(&b.port))
        });

        let offers = {
            let pending = self.offers();
            let mut list: Vec<&PendingOffer> = pending.values().collect();
            list.sort_by_key(|offer| offer.created_at);
            list.iter()
                .map(|offer| OfferView {
                    id: offer.id.clone(),
                    from_name: offer.from_name.clone(),
                    from_address: offer.from_address.clone(),
                    files_count: offer.files_count,
                    dirs_count: offer.dirs_count,
                    total_bytes: offer.total_bytes,
                    files: offer.preview.clone(),
                    more_files: offer.files_count.saturating_sub(offer.preview.len()),
                })
                .collect()
        };

        let transfers = {
            let map = self.transfers();
            let mut list: Vec<&TransferRecord> = map.values().collect();
            list.sort_by_key(|t| t.created_at);
            list.iter()
                .map(|t| TransferView {
                    id: t.id.clone(),
                    direction: t.direction.as_str().to_string(),
                    peer_name: t.peer_name.clone(),
                    status: t.status.as_str().to_string(),
                    total_bytes: t.total_bytes,
                    bytes_transferred: t.bytes_transferred,
                    files_count: t.files_count,
                    files_done: t.files_done,
                    skipped_count: t.skipped_count,
                    skipped: t.skipped.clone(),
                    can_retry: t.can_retry(),
                    current_file: t.current_file.clone(),
                    speed_bps: t.speed_bps,
                    error: t.error.clone(),
                    save_path: t.save_path.clone(),
                    created_at: t.created_at,
                    started_at: t.started_at,
                    finished_at: t.finished_at,
                })
                .collect()
        };

        Snapshot {
            revision,
            local: local_info,
            peers,
            offers,
            transfers,
            warning,
        }
    }

    /// Mark a transfer as finished and clean up its cancellation token.
    pub(crate) fn finalize_transfer(
        &self,
        id: &str,
        status: TransferStatus,
        error: Option<String>,
    ) {
        let _ = self.with_transfer(id, |record| {
            record.status = status;
            record.error = error;
            record.speed_bps = 0.0;
            record.current_file = None;
            record.finished_at = Some(now_ms());
            if status == TransferStatus::Completed {
                record.bytes_transferred = record.total_bytes;
            }
        });
        self.cancels().remove(id);
        self.publish();
    }

    /// Count one file as delivered.
    pub(crate) fn file_done(&self, id: &str, bytes: u64) {
        self.with_transfer(id, |record| record.files_done += 1);
        self.update_progress(id, bytes, None, false);
    }

    /// Leave one file out: its size no longer counts towards the total, and
    /// `bytes` is the progress without whatever part of it was sent.
    pub(crate) fn file_skipped(&self, id: &str, path: &str, reason: String, size: u64, bytes: u64) {
        self.with_transfer(id, |record| {
            record.total_bytes = record.total_bytes.saturating_sub(size);
            record.add_skipped(SkippedFile {
                path: path.to_string(),
                reason,
            });
        });
        self.update_progress(id, bytes, None, false);
    }

    /// Record progress. Publishes at most a few times per second.
    pub(crate) fn update_progress(
        &self,
        id: &str,
        bytes: u64,
        current_file: Option<&str>,
        force_publish: bool,
    ) {
        let now = Instant::now();
        let mut should_publish = force_publish;
        let updated = self.with_transfer(id, |record| {
            record.bytes_transferred = bytes;
            if let Some(file) = current_file {
                record.current_file = Some(file.to_string());
            }
            match record.sample_time {
                None => {
                    record.sample_time = Some(now);
                    record.sample_bytes = bytes;
                }
                Some(last) => {
                    let elapsed = now.duration_since(last).as_secs_f64();
                    if elapsed >= 0.12 {
                        let instant =
                            bytes.saturating_sub(record.sample_bytes) as f64 / elapsed;
                        record.speed_bps = if record.speed_bps <= 0.0 {
                            instant
                        } else {
                            record.speed_bps * 0.65 + instant * 0.35
                        };
                        record.sample_time = Some(now);
                        record.sample_bytes = bytes;
                        should_publish = true;
                    }
                }
            }
        });
        if updated.is_some() && should_publish {
            self.publish();
        }
    }
}

impl Inner {
    /// Speed is measured whenever bytes move, so only this can bring it down
    /// when they stop. Returns whether anything changed.
    fn reset_stalled_speeds(&self) -> bool {
        let mut changed = false;
        for record in self.transfers().values_mut() {
            let still = record.sample_time.is_some_and(|last| last.elapsed() >= STALL_AFTER);
            if still && record.speed_bps > 0.0 && record.status == TransferStatus::Transferring {
                record.speed_bps = 0.0;
                record.sample_time = Some(Instant::now());
                changed = true;
            }
        }
        changed
    }
}

// ---------------------------------------------------------------------------
// Engine options and handle
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct EngineOptions {
    pub settings: Settings,
    /// Where to persist settings changes. `None` disables persistence (tests).
    pub settings_path: Option<PathBuf>,
    /// Preferred TCP port for incoming transfers. `0`, or a port that is in
    /// use, picks a free one.
    pub tcp_port: u16,
    /// UDP port for LAN discovery. `0` disables discovery completely.
    pub discovery_port: u16,
    /// Broadcast announcements on the local network.
    pub enable_broadcast: bool,
    /// Extra destinations for announcements (used by loopback tests).
    pub extra_announce_targets: Vec<SocketAddr>,
    /// Override the random node ID (used by tests).
    pub device_id: Option<String>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            settings: Settings::default(),
            settings_path: None,
            tcp_port: 0,
            discovery_port: DISCOVERY_PORT,
            enable_broadcast: true,
            extra_announce_targets: Vec::new(),
            device_id: None,
        }
    }
}

pub struct Engine {
    settings_lock: Mutex<()>,
    inner: Arc<Inner>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Engine {
    /// Start the engine. Must be called from inside a Tokio runtime.
    pub async fn start(
        options: EngineOptions,
        on_change: Box<dyn Fn(Snapshot) + Send + Sync>,
    ) -> Result<Engine, String> {
        let key = Arc::new(
            StaticKey::generate()
                .map_err(|e| format!("BeamDrop couldn't generate its security key: {e}"))?,
        );
        let id = options
            .device_id
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let any_address = |port| SocketAddr::from(([0, 0, 0, 0], port));
        let listener = match TcpListener::bind(any_address(options.tcp_port)).await {
            // The preferred port is taken: any free one will do.
            Err(_) if options.tcp_port != 0 => TcpListener::bind(any_address(0)).await,
            result => result,
        };
        let tcp_listener = listener
            .map_err(|e| format!("BeamDrop couldn't open its transfer port: {e}"))?;
        let tcp_port = tcp_listener
            .local_addr()
            .map_err(|e| format!("BeamDrop couldn't determine its transfer port: {e}"))?
            .port();

        let net = scan_network();
        let addresses: Vec<String> = net.addresses.iter().map(|ip| ip.to_string()).collect();
        let direct_address = primary_direct_address(&net.addresses, tcp_port);

        let mut warning: Option<String> = None;
        let mut discovery_port: u16 = 0;
        let mut udp: Option<Arc<UdpSocket>> = None;
        if options.discovery_port != 0 {
            match bind_udp(options.discovery_port) {
                Ok(socket) => {
                    discovery_port = socket
                        .local_addr()
                        .map(|addr| addr.port())
                        .unwrap_or(options.discovery_port);
                    udp = Some(Arc::new(socket));
                }
                Err(error) => {
                    warning = Some(format!(
                        "Automatic discovery couldn't start on UDP port {} ({error}). You can still connect with the other device's direct address shown in its header.",
                        options.discovery_port
                    ));
                }
            }
        }

        let inner = Arc::new(Inner {
            local: RwLock::new(LocalState {
                id,
                name: options.settings.device_name.clone(),
                platform: platform_name().to_string(),
                tcp_port,
                discovery_port,
                addresses,
                direct_address,
                download_dir: options.settings.download_dir.clone(),
                check_updates: options.settings.check_updates,
                key,
                warning,
            }),
            settings_path: options.settings_path.clone(),
            peers: Mutex::new(HashMap::new()),
            manual_peers: Mutex::new(HashMap::new()),
            own_folders: Mutex::new(HashSet::new()),
            offer_memory: Arc::new(Semaphore::new(MAX_OFFER_MEMORY)),
            offers: Mutex::new(HashMap::new()),
            transfers: Mutex::new(HashMap::new()),
            cancels: Mutex::new(HashMap::new()),
            revision: Mutex::new(0),
            on_change,
        });

        let mut tasks: Vec<JoinHandle<()>> = Vec::new();

        {
            let downloads = options.settings.download_dir.clone();
            let started = SystemTime::now();
            tokio::task::spawn_blocking(move || receiver::remove_leftovers(&downloads, started));
        }

        // Accept loop for encrypted incoming connections.
        {
            let inner = inner.clone();
            let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
            tasks.push(tokio::spawn(async move {
                accept_loop(inner, tcp_listener, semaphore).await;
            }));
        }

        // Without a discovery socket this still keeps the direct address current,
        // which is then the only way for others to connect.
        tasks.push(tokio::spawn(announce_loop(
            inner.clone(),
            udp.clone(),
            options.enable_broadcast,
            options.extra_announce_targets.clone(),
            discovery_port,
        )));
        if let Some(socket) = udp {
            tasks.push(tokio::spawn(discovery_recv_loop(inner.clone(), socket)));
        }
        tasks.push(tokio::spawn(tick_loop(inner.clone())));

        Ok(Engine {
            inner,
            tasks: Mutex::new(tasks),
            settings_lock: Mutex::new(()),
        })
    }

    /// Stop background loops. Active connections finish on their own.
    pub fn shutdown(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.inner.build_snapshot()
    }

    // ----- settings -----

    pub fn update_name(&self, raw_name: &str) -> Result<Snapshot, String> {
        let name = normalize_device_name(raw_name)?;
        self.change_settings(|settings| settings.device_name = name)
    }

    pub fn set_download_dir(&self, raw_path: &str) -> Result<Snapshot, String> {
        if raw_path.trim().is_empty() {
            return Err("Choose a folder to save received files.".to_string());
        }
        let path = PathBuf::from(raw_path);
        if !path.is_absolute() {
            return Err("Choose a full folder path using the folder picker.".to_string());
        }
        std::fs::create_dir_all(&path).map_err(|e| {
            format!(
                "BeamDrop couldn't create or open the download folder \"{}\": {e}",
                path.display()
            )
        })?;
        self.change_settings(|settings| settings.download_dir = path)
    }

    pub fn check_updates(&self) -> bool {
        self.inner.local_read().check_updates
    }

    pub fn set_check_updates(&self, enabled: bool) -> Result<Snapshot, String> {
        self.change_settings(|settings| settings.check_updates = enabled)
    }

    /// Change the settings on disk and then here. One change at a time, or two
    /// at the same moment would undo each other.
    fn change_settings(&self, change: impl FnOnce(&mut Settings)) -> Result<Snapshot, String> {
        let _one_at_a_time = self.settings_lock.lock().unwrap_or_else(|e| e.into_inner());
        let before = self.settings();
        let mut settings = before.clone();
        change(&mut settings);
        if settings != before {
            self.save_settings(&settings)?;
            {
                let mut local = self.inner.local_write();
                local.name = settings.device_name;
                local.download_dir = settings.download_dir;
                local.check_updates = settings.check_updates;
            }
            self.inner.publish();
        }
        Ok(self.inner.build_snapshot())
    }

    fn settings(&self) -> Settings {
        let local = self.inner.local_read();
        Settings {
            device_name: local.name.clone(),
            download_dir: local.download_dir.clone(),
            check_updates: local.check_updates,
        }
    }

    fn save_settings(&self, settings: &Settings) -> Result<(), String> {
        if let Some(path) = &self.inner.settings_path {
            settings.save(path)?;
        }
        Ok(())
    }

    // ----- peers -----

    fn resolve_peer(&self, peer_id: &str) -> Option<PeerRecord> {
        {
            let peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(peer) = peers.get(peer_id) {
                if peer.last_seen.elapsed() <= PEER_TTL {
                    return Some(peer.clone());
                }
            }
        }
        let manual = self
            .inner
            .manual_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        manual.get(peer_id).cloned()
    }

    pub fn add_manual_peer(&self, address: &str) -> Result<Snapshot, String> {
        let addr = parse_direct_address(address)?;
        let SocketAddr::V4(v4) = addr else {
            return Err("Direct connections currently support IPv4 addresses only.".to_string());
        };
        let ip = *v4.ip();
        let port = v4.port();
        {
            let local = self.inner.local_read();
            if local.tcp_port == port {
                let net = scan_network();
                if net.addresses.contains(&ip) || ip.is_loopback() {
                    return Err(
                        "That's this device's own direct address. Enter the other device's address."
                            .to_string(),
                    );
                }
            }
        }
        let id = format!("manual:{ip}:{port}");
        {
            let mut manual = self
                .inner
                .manual_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = manual.get_mut(&id) {
                existing.last_seen = Instant::now();
            } else {
                manual.insert(
                    id.clone(),
                    PeerRecord {
                        id,
                        name: format!("Device at {ip}"),
                        address: IpAddr::V4(ip),
                        port,
                        platform: "unknown".to_string(),
                        public_key: None,
                        is_manual: true,
                        last_seen: Instant::now(),
                        address_seen: Instant::now(),
                    },
                );
            }
        }
        self.inner.publish();
        Ok(self.inner.build_snapshot())
    }

    pub fn remove_manual_peer(&self, peer_id: &str) -> Result<Snapshot, String> {
        let mut manual = self
            .inner
            .manual_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let removed = manual.remove(peer_id).is_some();
        drop(manual);
        if removed {
            self.inner.publish();
        }
        Ok(self.inner.build_snapshot())
    }

    // ----- sending -----

    pub fn send_files(&self, peer_id: &str, paths: Vec<String>) -> Result<Snapshot, String> {
        // Unreadable items are reported by the scan instead of blocking the rest.
        let items = paths.into_iter().map(|path| SendItem::Path(path.into())).collect();
        self.send_items(peer_id, items)
    }

    pub fn send_items(&self, peer_id: &str, items: Vec<SendItem>) -> Result<Snapshot, String> {
        if items.is_empty() {
            return Err("Choose at least one file or folder to send.".to_string());
        }
        if items.len() > MAX_FILES {
            return Err(format!(
                "Too many items were selected at once (the limit is {MAX_FILES}). Select the folder that holds them instead."
            ));
        }
        let peer = self.resolve_peer(peer_id).ok_or_else(|| {
            "That device is no longer nearby. Wait for it to reappear or add its direct address again."
                .to_string()
        })?;
        Ok(self.start_send(peer, items))
    }

    /// Send the same items again after a transfer failed, was declined, or was
    /// cancelled. The new attempt replaces the old entry in the list.
    pub fn retry_transfer(&self, transfer_id: &str) -> Result<Snapshot, String> {
        let (source, peer_name) = self
            .inner
            .with_transfer(transfer_id, |record| {
                let source = record.source.clone().filter(|_| record.can_retry())?;
                Some((source, record.peer_name.clone()))
            })
            .flatten()
            .ok_or_else(|| "This transfer can't be sent again.".to_string())?;
        // A laptop gets a new ID when BeamDrop restarts on it, so fall back to
        // the only nearby laptop with the same name.
        let peer = self
            .resolve_peer(&source.peer_id)
            .map_or_else(|| self.only_peer_named(&peer_name), Ok)?;
        // Whoever removes the old entry sends it again, so two quick clicks
        // can't start two transfers.
        if self.inner.transfers().remove(transfer_id).is_none() {
            return Err("This transfer can't be sent again.".to_string());
        }
        Ok(self.start_send(peer, source.items.clone()))
    }

    fn only_peer_named(&self, name: &str) -> Result<PeerRecord, String> {
        let peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
        let mut matches = peers
            .values()
            .filter(|peer| peer.name == name && peer.last_seen.elapsed() <= PEER_TTL);
        match (matches.next(), matches.next()) {
            (Some(peer), None) => Ok(peer.clone()),
            (Some(_), Some(_)) => Err(format!(
                "More than one nearby device is called {name}. Choose the right one in the list and send the files again."
            )),
            (None, _) => Err(format!(
                "{name} isn't nearby right now. Open BeamDrop on it and try again."
            )),
        }
    }

    pub fn has_active_transfers(&self) -> bool {
        self.inner
            .transfers()
            .values()
            .any(|record| record.status.is_active())
    }

    /// Whether restarting now would interrupt someone: a transfer is running, or
    /// another laptop is waiting for an answer.
    pub fn is_busy(&self) -> bool {
        // Offers first: an accepted one becomes a transfer, never the reverse.
        !self.inner.offers().is_empty() || self.has_active_transfers()
    }

    fn start_send(&self, peer: PeerRecord, items: Vec<SendItem>) -> Snapshot {
        let transfer_id = Uuid::new_v4().to_string();
        let cancel = CancellationToken::new();
        self.inner
            .cancels()
            .insert(transfer_id.clone(), cancel.clone());
        self.inner.transfers().insert(
            transfer_id.clone(),
            TransferRecord::new_send(
                transfer_id.clone(),
                peer.name.clone(),
                TransferSource {
                    peer_id: peer.id.clone(),
                    items: items.clone(),
                },
            ),
        );
        self.inner.publish();

        let inner = self.inner.clone();
        let task_id = transfer_id.clone();
        tokio::spawn(async move {
            sender::run_send_task(inner, task_id, peer, items, cancel).await;
        });

        self.inner.build_snapshot()
    }

    // ----- receiving -----

    pub fn respond_offer(&self, offer_id: &str, accept: bool) -> Result<Snapshot, String> {
        const GONE: &str = "This transfer offer is no longer available.";
        let pending = {
            // Swap the offer for its transfer in one step, so no snapshot in
            // between can show neither of them.
            let mut offers = self.inner.offers();
            let pending = offers.remove(offer_id).ok_or_else(|| GONE.to_string())?;
            if accept {
                self.inner
                    .cancels()
                    .insert(pending.id.clone(), CancellationToken::new());
                self.inner
                    .transfers()
                    .insert(pending.id.clone(), TransferRecord::new_receive(&pending));
            }
            pending
        };
        let withdrawn = pending.accepted.send(accept).is_err();
        if withdrawn && accept {
            self.inner.transfers().remove(offer_id);
            self.inner.cancels().remove(offer_id);
        }
        self.inner.publish();
        if withdrawn {
            return Err(GONE.to_string());
        }
        Ok(self.inner.build_snapshot())
    }

    // ----- transfers -----

    pub fn cancel_transfer(&self, transfer_id: &str) -> Result<Snapshot, String> {
        {
            let transfers = self.inner.transfers();
            let Some(record) = transfers.get(transfer_id) else {
                return Err("That transfer is no longer in the list.".to_string());
            };
            if !record.status.is_active() {
                return Err("This transfer has already finished.".to_string());
            }
        }
        let token = self.inner.cancels().get(transfer_id).cloned();
        match token {
            Some(token) => token.cancel(),
            None => return Err("This transfer has already finished.".to_string()),
        }
        Ok(self.inner.build_snapshot())
    }

    pub fn dismiss_transfer(&self, transfer_id: &str) -> Result<Snapshot, String> {
        {
            let mut transfers = self.inner.transfers();
            if transfers
                .get(transfer_id)
                .is_some_and(|record| record.status.is_active())
            {
                return Err("Cancel this transfer before removing it from the list.".to_string());
            }
            transfers.remove(transfer_id);
        }
        self.inner.publish();
        Ok(self.inner.build_snapshot())
    }

    pub fn clear_finished(&self) -> Result<Snapshot, String> {
        let mut transfers = self.inner.transfers();
        let before = transfers.len();
        transfers.retain(|_, record| record.status.is_active());
        let changed = transfers.len() != before;
        drop(transfers);
        if changed {
            self.inner.publish();
        }
        Ok(self.inner.build_snapshot())
    }
}

// ---------------------------------------------------------------------------
// Network helpers
// ---------------------------------------------------------------------------

struct NetworkInfo {
    addresses: Vec<Ipv4Addr>,
    broadcasts: Vec<Ipv4Addr>,
}

/// Enumerate usable IPv4 addresses (private LAN ranges first) and their subnet
/// broadcast addresses.
fn scan_network() -> NetworkInfo {
    let mut addresses: Vec<Ipv4Addr> = Vec::new();
    let mut broadcasts: Vec<Ipv4Addr> = Vec::new();
    let mut on_card: HashSet<Ipv4Addr> = HashSet::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            let real = is_network_card(&interface.name, interface.is_p2p);
            let IfAddr::V4(v4) = interface.addr else {
                continue;
            };
            let ip = v4.ip;
            if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() {
                continue;
            }
            if !addresses.contains(&ip) {
                addresses.push(ip);
            }
            if real {
                on_card.insert(ip);
            }
            if let Some(broadcast) = v4.broadcast {
                if !broadcast.is_unspecified()
                    && !broadcast.is_loopback()
                    && !broadcast.is_multicast()
                    && !broadcasts.contains(&broadcast)
                {
                    broadcasts.push(broadcast);
                }
            }
        }
    }
    // The address other laptops can reach belongs to a real network card, and is
    // the one the system itself uses for the network. Virtual adapters (Docker,
    // WSL, Hyper-V, VirtualBox) are private too, and a VPN takes over the default
    // route; either would otherwise be shown as this laptop's direct address.
    let routed = default_route_address();
    addresses.sort_by_key(|ip| {
        (!on_card.contains(ip), Some(*ip) != routed, !ip.is_private(), ip.octets())
    });
    NetworkInfo {
        addresses,
        broadcasts,
    }
}

/// Whether a network interface is Wi-Fi or a cable rather than a VPN, a bridge or
/// a container network.
#[cfg(target_os = "linux")]
fn is_network_card(name: &str, _is_p2p: bool) -> bool {
    // Only hardware has a device behind it.
    std::path::Path::new("/sys/class/net").join(name).join("device").exists()
}

#[cfg(target_os = "android")]
fn is_network_card(name: &str, _is_p2p: bool) -> bool {
    // Apps can't look into /sys here. Mobile data is hardware too, but no other
    // device can be reached through it.
    ["wlan", "swlan", "ap", "eth", "usb", "rndis"].iter().any(|kind| name.starts_with(kind))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn is_network_card(_name: &str, is_p2p: bool) -> bool {
    !is_p2p
}

/// Local address of the default route. Connecting a UDP socket only looks up the
/// route; nothing is sent. The target is reserved for documentation (RFC 5737).
fn default_route_address() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn primary_direct_address(addresses: &[Ipv4Addr], tcp_port: u16) -> String {
    match addresses.first() {
        Some(ip) => format!("{ip}:{tcp_port}"),
        None => format!("127.0.0.1:{tcp_port}"),
    }
}

fn bind_udp(port: u16) -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_broadcast(true)?;
    socket.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    socket.set_nonblocking(true)?;
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

async fn accept_loop(inner: Arc<Inner>, listener: TcpListener, semaphore: Arc<Semaphore>) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    // Too many simultaneous connections; drop this one.
                    drop(stream);
                    continue;
                };
                let inner = inner.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    receiver::handle_incoming(inner, stream, addr).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn announce_loop(
    inner: Arc<Inner>,
    udp: Option<Arc<UdpSocket>>,
    broadcast_enabled: bool,
    extra_targets: Vec<SocketAddr>,
    discovery_port: u16,
) {
    let mut interval = tokio::time::interval(DISCOVERY_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;

        // Interfaces can come and go (Wi-Fi reconnects), so refresh each round.
        let net = scan_network();
        let mut changed = false;
        {
            let mut local = inner.local_write();
            let new_addresses: Vec<String> =
                net.addresses.iter().map(|ip| ip.to_string()).collect();
            let new_direct = primary_direct_address(&net.addresses, local.tcp_port);
            if local.addresses != new_addresses || local.direct_address != new_direct {
                local.addresses = new_addresses;
                local.direct_address = new_direct;
                changed = true;
            }
        }
        if changed {
            inner.publish();
        }

        let Some(udp) = &udp else {
            continue;
        };
        let packet = {
            let local = inner.local_read();
            build_packet(
                &local.id,
                &local.name,
                local.tcp_port,
                local.key.public(),
                &local.platform,
            )
        };
        if packet.is_empty() {
            continue;
        }

        let mut targets: Vec<SocketAddr> = Vec::new();
        if broadcast_enabled {
            targets.push(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::BROADCAST),
                discovery_port,
            ));
            targets.push(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                discovery_port,
            ));
            for broadcast in &net.broadcasts {
                targets.push(SocketAddr::new(IpAddr::V4(*broadcast), discovery_port));
            }
        }
        targets.extend(extra_targets.iter().copied());
        targets.sort();
        targets.dedup();
        for target in targets {
            let _ = udp.send_to(&packet, target).await;
        }
    }
}

async fn discovery_recv_loop(inner: Arc<Inner>, udp: Arc<UdpSocket>) {
    let mut buffer = vec![0u8; 2048];
    loop {
        match udp.recv_from(&mut buffer).await {
            Ok((length, source)) => {
                let IpAddr::V4(source_ip) = source.ip() else {
                    continue;
                };
                let Some(announce) = parse_packet(&buffer[..length]) else {
                    continue;
                };
                let Ok(public_key) = decode_public_key(&announce.public_key) else {
                    continue;
                };
                {
                    let local = inner.local_read();
                    // A phone emulator or virtual machine on this computer is heard at
                    // this computer's own address. With the same port, that address
                    // leads back here and not to the other device.
                    let own_address = announce.port == local.tcp_port
                        && (source_ip.is_loopback()
                            || local.addresses.contains(&source_ip.to_string()));
                    if announce.id == local.id || own_address {
                        continue;
                    }
                }

                let mut changed = false;
                {
                    let mut peers = inner.peers.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    if !peers.contains_key(&announce.id) {
                        // Whatever was at this address and port before is gone:
                        // BeamDrop gets a new ID each time it is started.
                        peers.retain(|_, peer| {
                            (peer.address, peer.port) != (IpAddr::V4(source_ip), announce.port)
                        });
                    }
                    let full = peers.len() >= MAX_PEERS;
                    match peers.get_mut(&announce.id) {
                        // A laptop keeps its key for as long as it keeps its ID,
                        // so this is someone else posing as it.
                        Some(existing) if existing.public_key.as_deref() != Some(public_key.as_slice()) => {}
                        Some(existing) => {
                            // A laptop on two networks is heard at two addresses.
                            // Stay with one for as long as it works.
                            let address = IpAddr::V4(source_ip);
                            if existing.address != address
                                && existing.address_seen.elapsed() > ADDRESS_TTL
                            {
                                existing.address = address;
                                changed = true;
                            }
                            if existing.address == address {
                                existing.address_seen = now;
                            }
                            if existing.port != announce.port
                                || existing.name != announce.name
                                || existing.platform != announce.platform
                            {
                                changed = true;
                                existing.port = announce.port;
                                existing.name = announce.name;
                                existing.platform = announce.platform;
                            }
                            existing.last_seen = now;
                        }
                        None if full => {}
                        None => {
                            peers.insert(
                                announce.id.clone(),
                                PeerRecord {
                                    id: announce.id,
                                    name: announce.name,
                                    address: IpAddr::V4(source_ip),
                                    port: announce.port,
                                    platform: announce.platform,
                                    public_key: Some(public_key),
                                    is_manual: false,
                                    last_seen: now,
                                    address_seen: now,
                                },
                            );
                            changed = true;
                        }
                    }
                }
                if changed {
                    inner.publish();
                }
            }
            Err(error) => {
                // On Windows, an ICMP "port unreachable" from an earlier send can
                // surface as ConnectionReset on the next receive. Just keep going.
                if error.kind() == ErrorKind::ConnectionReset {
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Expire laptops that stopped announcing, and speeds of transfers that stand still.
async fn tick_loop(inner: Arc<Inner>) {
    let mut interval = tokio::time::interval(TICK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let removed = {
            let mut peers = inner.peers.lock().unwrap_or_else(|e| e.into_inner());
            let before = peers.len();
            peers.retain(|_, peer| peer.last_seen.elapsed() <= PEER_TTL);
            peers.len() != before
        };
        if inner.reset_stalled_speeds() || removed {
            inner.publish();
        }
    }
}
