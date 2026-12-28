//! Shared test lab: seeded random file trees, a proxy that misbehaves on
//! purpose, and checks that compare what the engines report with what is
//! really on disk. Used by `simulations`, `experiments` and `edge_cases`.
#![allow(dead_code)]

use beamdrop_lib::config::Settings;
use beamdrop_lib::engine::{Engine, EngineOptions, Snapshot, TransferView};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Longest a single run may take before it counts as a hang.
pub const HANG: Duration = Duration::from_secs(45);

// ---------------------------------------------------------------------------
// Randomness (splitmix64: the same seed gives the same run on every machine)
// ---------------------------------------------------------------------------

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn range(&mut self, low: u64, high: u64) -> u64 {
        low + self.below(high - low + 1)
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
    pub fn fraction(&mut self) -> f64 {
        self.below(1_000_001) as f64 / 1_000_000.0
    }
}

pub fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
    out.truncate(len);
    out
}

// ---------------------------------------------------------------------------
// Files on disk
// ---------------------------------------------------------------------------

pub struct TestDir(pub PathBuf);

impl TestDir {
    pub fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("beamdrop-lab-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }
    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::File::create(path).unwrap().write_all(bytes).unwrap();
}

pub fn hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex()[..16].to_string()
}

/// Every file below `root` as relative path -> content hash. Folders are
/// listed with a trailing slash and no hash.
pub fn tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if path.is_dir() {
                out.insert(format!("{rel}/"), String::new());
                walk(root, &path, out);
            } else {
                // A file can disappear between the listing and the read while a
                // transfer is still cleaning up. Callers only look afterwards.
                out.insert(rel, std::fs::read(&path).map(|b| hash(&b)).unwrap_or_default());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// "name (2).ext" -> "name.ext" in the first path component, so a tree can be
/// compared without knowing which number a clashing name got.
pub fn without_number(rel: &str) -> String {
    let (root, rest) = match rel.find('/') {
        Some(slash) => rel.split_at(slash),
        None => (rel, ""),
    };
    let mut name = root.to_string();
    if let Some(open) = name.rfind(" (") {
        if let Some(close) = name[open..].find(')') {
            if name[open + 2..open + close].chars().all(|c| c.is_ascii_digit()) {
                name.replace_range(open..open + close + 1, "");
            }
        }
    }
    format!("{name}{rest}")
}

/// Files only, with numbers removed, as a sorted list that keeps duplicates.
pub fn files_of(tree: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut list: Vec<_> = tree
        .iter()
        .filter(|(path, _)| !path.ends_with('/'))
        .map(|(path, hash)| (without_number(path), hash.clone()))
        .collect();
    list.sort();
    list
}

// ---------------------------------------------------------------------------
// Engines
// ---------------------------------------------------------------------------

/// Watches every snapshot an engine publishes and notes anything impossible.
#[derive(Default)]
pub struct Watch {
    revision: u64,
    ended: HashMap<String, String>,
    pub problems: Vec<String>,
}

impl Watch {
    fn observe(&mut self, snapshot: &Snapshot) {
        if snapshot.revision <= self.revision {
            self.problems.push(format!("revision went from {} to {}", self.revision, snapshot.revision));
        }
        self.revision = snapshot.revision;
        for t in &snapshot.transfers {
            if t.bytes_transferred > t.total_bytes {
                self.problems.push(format!("{} of {} bytes ({})", t.bytes_transferred, t.total_bytes, t.status));
            }
            if t.files_done + t.skipped_count > t.files_count {
                self.problems.push(format!(
                    "{} done and {} skipped of {} files",
                    t.files_done, t.skipped_count, t.files_count
                ));
            }
            if !t.speed_bps.is_finite() || t.speed_bps < 0.0 {
                self.problems.push(format!("speed {}", t.speed_bps));
            }
            if snapshot.offers.iter().any(|offer| offer.id == t.id) {
                self.problems.push("an offer and its transfer were shown together".into());
            }
            if let Some(before) = self.ended.get(&t.id) {
                if *before != t.status {
                    self.problems.push(format!("a transfer went from {before} to {}", t.status));
                }
            }
            if t.finished_at.is_some() {
                self.ended.insert(t.id.clone(), t.status.clone());
            }
        }
    }
}

pub struct Node {
    pub engine: Engine,
    pub downloads: PathBuf,
    pub watch: Arc<Mutex<Watch>>,
}

impl Node {
    pub async fn start(name: &str, downloads: PathBuf) -> Node {
        Self::start_with(name, downloads, |_| {}).await
    }

    pub async fn start_with(name: &str, downloads: PathBuf, change: impl FnOnce(&mut EngineOptions)) -> Node {
        let mut options = EngineOptions {
            settings: Settings {
                device_name: name.to_string(),
                download_dir: downloads.clone(),
                ..Default::default()
            },
            settings_path: None,
            tcp_port: 0,
            discovery_port: 0,
            enable_broadcast: false,
            extra_announce_targets: Vec::new(),
            device_id: None,
        };
        change(&mut options);
        let watch = Arc::new(Mutex::new(Watch::default()));
        let seen = watch.clone();
        let engine = Engine::start(options, Box::new(move |s| seen.lock().unwrap().observe(&s)))
            .await
            .expect("engine should start");
        Node { engine, downloads, watch }
    }

    pub fn port(&self) -> u16 {
        self.engine.snapshot().local.tcp_port
    }

    /// Send to whatever listens on a loopback port. Returns the transfer ID.
    pub fn send(&self, port: u16, paths: &[PathBuf]) -> String {
        let before: Vec<String> = self.engine.snapshot().transfers.into_iter().map(|t| t.id).collect();
        self.engine.add_manual_peer(&format!("127.0.0.1:{port}")).unwrap();
        let paths = paths.iter().map(|p| p.to_string_lossy().to_string()).collect();
        let after = self.engine.send_files(&format!("manual:127.0.0.1:{port}"), paths).unwrap();
        after.transfers.into_iter().find(|t| !before.contains(&t.id)).unwrap().id
    }

    pub fn transfer(&self, id: &str) -> Option<TransferView> {
        self.engine.snapshot().transfers.into_iter().find(|t| t.id == id)
    }

    pub async fn until<T>(&self, what: &str, check: impl Fn(&Snapshot) -> Option<T>) -> Result<T, String> {
        let deadline = Instant::now() + HANG;
        loop {
            let snapshot = self.engine.snapshot();
            if let Some(value) = check(&snapshot) {
                return Ok(value);
            }
            if Instant::now() > deadline {
                return Err(format!("hang while waiting for {what}: {:?}", snapshot.transfers));
            }
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
    }

    pub async fn offer(&self, id: &str) -> Result<(), String> {
        self.until("the offer", |s| s.offers.iter().any(|o| o.id == id).then_some(())).await
    }

    pub async fn end(&self, id: &str) -> Result<TransferView, String> {
        self.until("the end", |s| {
            s.transfers.iter().find(|t| t.id == id && t.finished_at.is_some()).cloned()
        })
        .await
    }

    pub fn problems(&self) -> Result<(), String> {
        match self.watch.lock().unwrap().problems.first() {
            Some(problem) => Err(format!("impossible state shown: {problem}")),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// A network that misbehaves
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct Link {
    pub delay_ms: u64,
    /// Bytes per second. 0 means as fast as possible.
    pub rate: u64,
    /// Largest piece forwarded at once. 0 means 16 KB.
    pub piece: usize,
    /// Close both sides after this many bytes from the sender.
    pub cut_at: Option<u64>,
    /// Flip one bit in this byte from the sender.
    pub flip_at: Option<u64>,
}

pub struct Proxy {
    pub port: u16,
    pub forwarded: watch::Receiver<u64>,
}

impl Proxy {
    /// Wait until the sender's side has pushed `bytes` through.
    pub async fn reached(&self, bytes: u64) {
        let mut forwarded = self.forwarded.clone();
        // An error means the connection ended first, which also ends the wait.
        let _ = tokio::time::timeout(HANG, forwarded.wait_for(|n| *n >= bytes)).await;
    }
}

pub async fn proxy(target: u16, link: Link) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (progress, forwarded) = watch::channel(0u64);
    tokio::spawn(async move {
        let Ok((client, _)) = listener.accept().await else { return };
        let Ok(server) = TcpStream::connect(("127.0.0.1", target)).await else { return };
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();
        let back = tokio::spawn(async move {
            let mut buffer = vec![0u8; 16 * 1024];
            while let Ok(read @ 1..) = server_read.read(&mut buffer).await {
                if link.delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(link.delay_ms)).await;
                }
                if client_write.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
            let _ = client_write.shutdown().await;
        });
        let piece = if link.piece == 0 { 16 * 1024 } else { link.piece };
        let mut buffer = vec![0u8; piece];
        let mut total = 0u64;
        let started = Instant::now();
        loop {
            let room = match link.cut_at {
                Some(cut) if total >= cut => {
                    back.abort();
                    return;
                }
                Some(cut) => piece.min((cut - total) as usize),
                None => piece,
            };
            let Ok(read @ 1..) = client_read.read(&mut buffer[..room]).await else { break };
            if let Some(flip) = link.flip_at {
                if (total..total + read as u64).contains(&flip) {
                    buffer[(flip - total) as usize] ^= 0x10;
                }
            }
            if link.delay_ms > 0 && total == 0 {
                tokio::time::sleep(Duration::from_millis(link.delay_ms)).await;
            }
            if server_write.write_all(&buffer[..read]).await.is_err() {
                break;
            }
            total += read as u64;
            let _ = progress.send(total);
            if link.rate > 0 {
                let due = Duration::from_secs_f64(total as f64 / link.rate as f64);
                let ahead = due.saturating_sub(started.elapsed());
                // Timers tick in milliseconds, so shorter waits are saved up.
                if ahead > Duration::from_millis(2) {
                    tokio::time::sleep(ahead).await;
                }
            }
        }
        let _ = server_write.shutdown().await;
        let _ = back.await;
    });
    Proxy { port, forwarded }
}

// ---------------------------------------------------------------------------
// Running many cases at once and writing down what happened
// ---------------------------------------------------------------------------

pub struct Report {
    pub name: String,
    pub outcome: Result<String, String>,
}

/// Run every case, `BEAMDROP_LAB_JOBS` at a time, and fail at the end if any
/// failed. `BEAMDROP_LAB_ONLY=<text>` runs the cases whose name contains it.
/// `BEAMDROP_LAB_OUT=<folder>` keeps one line per case in `<kind>.tsv`.
pub async fn run_all<F, Fut>(kind: &str, expected: usize, names: Vec<String>, run: F)
where
    F: Fn(usize) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, String>> + Send + 'static,
{
    assert_eq!(names.len(), expected, "the {kind} plan has the wrong size");
    let only = std::env::var("BEAMDROP_LAB_ONLY").unwrap_or_default();
    let jobs = std::env::var("BEAMDROP_LAB_JOBS").ok().and_then(|v| v.parse().ok()).unwrap_or(12);
    let gate = Arc::new(tokio::sync::Semaphore::new(jobs));
    let slowest = Arc::new(AtomicU64::new(0));
    let run = Arc::new(run);
    let started = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for (index, name) in names.into_iter().enumerate() {
        if !name.contains(&only) {
            continue;
        }
        let (gate, run, slowest) = (gate.clone(), run.clone(), slowest.clone());
        set.spawn(async move {
            let _turn = gate.acquire_owned().await.unwrap();
            let begin = Instant::now();
            // A panic inside a case is that case's failure, not the end of the run.
            let outcome = match tokio::spawn(run(index)).await {
                Ok(outcome) => outcome,
                Err(error) => Err(format!("panicked: {error}")),
            };
            slowest.fetch_max(begin.elapsed().as_millis() as u64, Ordering::Relaxed);
            (index, Report { name, outcome })
        });
    }
    let mut reports: Vec<(usize, Report)> = Vec::new();
    while let Some(done) = set.join_next().await {
        reports.push(done.unwrap());
    }
    reports.sort_by_key(|(index, _)| *index);

    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    let mut failed = Vec::new();
    let mut lines = String::from("case\tresult\tdetail\n");
    for (_, report) in &reports {
        let (result, detail) = match &report.outcome {
            Ok(detail) => ("pass", detail),
            Err(detail) => {
                failed.push(format!("{}: {detail}", report.name));
                ("FAIL", detail)
            }
        };
        *tally.entry(format!("{result} {}", if result == "pass" { detail } else { "" })).or_default() += 1;
        lines += &format!("{}\t{result}\t{}\n", report.name, detail.replace(['\n', '\t'], " "));
    }
    if let Ok(folder) = std::env::var("BEAMDROP_LAB_OUT") {
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(Path::new(&folder).join(format!("{kind}.tsv")), lines).unwrap();
    }
    println!(
        "{kind}: {} ran, {} failed, {:.1} s, slowest {} ms",
        reports.len(),
        failed.len(),
        started.elapsed().as_secs_f64(),
        slowest.load(Ordering::Relaxed)
    );
    for (outcome, count) in &tally {
        println!("  {count:>5}  {outcome}");
    }
    assert!(!reports.is_empty(), "nothing matched BEAMDROP_LAB_ONLY={only}");
    assert!(failed.is_empty(), "{} {kind} failed:\n{}", failed.len(), failed.join("\n"));
}
