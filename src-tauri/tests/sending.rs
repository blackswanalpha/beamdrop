//! Sending: what is left out, and what both sides see when it goes wrong. Most
//! of these failed before the fixes they guard.
use beamdrop_lib::config::Settings;
use beamdrop_lib::engine::{Engine, EngineOptions, Snapshot, TransferView};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TestDir(PathBuf);
impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bd-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
async fn start(name: &str, dir: &Path) -> Engine {
    let options = EngineOptions {
        settings: Settings {
            device_name: name.into(),
            download_dir: dir.to_path_buf(),
            ..Default::default()
        },
        settings_path: None,
        tcp_port: 0,
        discovery_port: 0,
        enable_broadcast: false,
        extra_announce_targets: Vec::new(),
        device_id: None,
    };
    Engine::start(options, Box::new(|_| {})).await.unwrap()
}
async fn wait_for<T>(e: &Engine, what: &str, check: impl Fn(&Snapshot) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let s = e.snapshot();
        if let Some(v) = check(&s) {
            return v;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {:#?}",
            s.transfers
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
async fn wait_done(e: &Engine, id: &str) -> TransferView {
    wait_for(e, "end", |s| {
        s.transfers
            .iter()
            .find(|t| t.id == id && t.finished_at.is_some())
            .cloned()
    })
    .await
}
fn view(e: &Engine, id: &str) -> TransferView {
    e.snapshot()
        .transfers
        .into_iter()
        .find(|t| t.id == id)
        .unwrap()
}
fn send(from: &Engine, port: u16, paths: &[PathBuf]) -> String {
    let address = format!("127.0.0.1:{port}");
    from.add_manual_peer(&address).unwrap();
    let before: Vec<String> = from
        .snapshot()
        .transfers
        .into_iter()
        .map(|t| t.id)
        .collect();
    let s = from
        .send_files(
            &format!("manual:{address}"),
            paths.iter().map(|p| p.to_string_lossy().into()).collect(),
        )
        .unwrap();
    s.transfers
        .into_iter()
        .find(|t| !before.contains(&t.id))
        .unwrap()
        .id
}
async fn wait_offer(e: &Engine, id: &str) {
    wait_for(e, "offer", |s| {
        s.offers.iter().any(|o| o.id == id).then_some(())
    })
    .await
}
fn show(label: &str, t: &TransferView) {
    println!(
        "{label:8} status={} files_done={}/{} skipped={} error={:?}",
        t.status, t.files_done, t.files_count, t.skipped_count, t.error
    );
    for s in &t.skipped {
        println!("         skipped {:?}: {}", s.path, s.reason);
    }
}
fn tree(dir: &Path) -> Vec<String> {
    fn go(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().to_string();
            let m = e.metadata().unwrap();
            if m.is_dir() {
                out.push(rel + "/");
                go(base, &p, out)
            } else if m.file_type().is_symlink() {
                out.push(format!("{rel} (symlink)"))
            } else {
                out.push(format!("{rel} ({} bytes)", m.len()))
            }
        }
    }
    let mut out = Vec::new();
    go(dir, dir, &mut out);
    out.sort();
    out
}

/// One connection through a link. sender->receiver: forwards at `rate` bytes/s
/// (0 = unlimited) and never beyond `allow` total bytes. receiver->sender: unrestricted.
struct Link {
    port: u16,
    allow: Arc<AtomicU64>,
    passed: Arc<AtomicU64>,
}
async fn link(target: u16, allow: u64, rate: u64) -> Link {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(4).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (allow, passed) = (Arc::new(AtomicU64::new(allow)), Arc::new(AtomicU64::new(0)));
    let (a, p) = (allow.clone(), passed.clone());
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = tokio::net::TcpStream::connect(("127.0.0.1", target))
            .await
            .unwrap();
        server.set_nodelay(true).unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut sr, &mut cw).await;
        });
        let mut buf = vec![0u8; 8 * 1024];
        let begin = Instant::now();
        loop {
            while p.load(SeqCst) >= a.load(SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let n = cr.read(&mut buf).await.unwrap_or(0);
            if n == 0 || sw.write_all(&buf[..n]).await.is_err() {
                break;
            }
            let total = p.fetch_add(n as u64, SeqCst) + n as u64;
            if rate > 0 {
                let due = Duration::from_secs_f64(total as f64 / rate as f64);
                if let Some(wait) = due.checked_sub(begin.elapsed()) {
                    tokio::time::sleep(wait).await;
                }
            }
        }
    });
    Link {
        port,
        allow,
        passed,
    }
}
const OPEN: u64 = u64::MAX;

/// Harness check: must PASS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_slow_link_transfer_completes() {
    let root = TestDir::new("control");
    std::fs::write(root.join("a.bin"), vec![7u8; 3_000_000]).unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let l = link(bob.snapshot().local.tcp_port, OPEN, 1_000_000).await;
    let id = send(&alice, l.port, &[root.join("a.bin")]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
    show("sender", &s);
    show("receiver", &r);
    assert_eq!(
        (s.status.as_str(), r.status.as_str()),
        ("completed", "completed")
    );
    assert!(l.passed.load(SeqCst) > 3_000_000);
}

/// Two small files, then a large one that is nowhere near finished when the
/// sender presses Cancel (so this is NOT the cancel-after-everything-was-sent case).
async fn sender_cancel_on_slow_link(rate: u64) {
    let root = TestDir::new("slowcancel");
    let docs = root.join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("a.bin"), vec![1u8; 200_000]).unwrap();
    std::fs::write(docs.join("b.bin"), vec![2u8; 200_000]).unwrap();
    std::fs::File::create(docs.join("video.mp4"))
        .unwrap()
        .set_len(500_000_000)
        .unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let l = link(bob.snapshot().local.tcp_port, OPEN, rate).await;
    let id = send(&alice, l.port, &[docs]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    wait_for(&bob, "two files saved", |s| {
        s.transfers
            .iter()
            .any(|t| t.id == id && t.files_done == 2)
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let at = view(&alice, &id);
    let begin = Instant::now();
    alice.cancel_transfer(&id).unwrap();
    let s = wait_done(&alice, &id).await;
    let took = begin.elapsed().as_secs_f64();
    let r = wait_done(&bob, &id).await;
    let files = tree(&root.join("b"));
    println!(
        "link {} KB/s, cancelled at {}/{} bytes, sender took {took:.1}s",
        rate / 1000,
        at.bytes_transferred,
        at.total_bytes
    );
    show("sender", &s);
    show("receiver", &r);
    println!("left on receiver: {files:?}");
    assert_eq!(
        (s.status.as_str(), r.status.as_str()),
        ("cancelled", "cancelled")
    );
    assert!(
        files.is_empty(),
        "cancel must delete everything on the receiver"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_cancel_200kbs() {
    sender_cancel_on_slow_link(200_000).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_cancel_400kbs() {
    sender_cancel_on_slow_link(400_000).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_cancel_1000kbs() {
    sender_cancel_on_slow_link(1_000_000).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_cancel_3000kbs() {
    sender_cancel_on_slow_link(3_000_000).await
}

/// The link freezes (Wi-Fi roaming) while the sender cancels, then recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_cancel_during_short_stall() {
    let root = TestDir::new("stallcancel");
    let docs = root.join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("a.bin"), vec![1u8; 200_000]).unwrap();
    std::fs::File::create(docs.join("video.mp4"))
        .unwrap()
        .set_len(500_000_000)
        .unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let l = link(bob.snapshot().local.tcp_port, 3_000_000, 0).await;
    let id = send(&alice, l.port, &[docs]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    wait_for(&bob, "a file saved", |s| {
        s.transfers
            .iter()
            .any(|t| t.id == id && t.files_done == 1)
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    alice.cancel_transfer(&id).unwrap();
    let s = wait_done(&alice, &id).await;
    l.allow.store(OPEN, SeqCst);
    let r = wait_done(&bob, &id).await;
    show("sender", &s);
    show("receiver", &r);
    let files = tree(&root.join("b"));
    println!("left on receiver: {files:?}");
    assert_eq!(
        (s.status.as_str(), r.status.as_str()),
        ("cancelled", "cancelled")
    );
    assert!(
        files.is_empty(),
        "cancel must delete everything on the receiver"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_cancel_on_slow_link() {
    let root = TestDir::new("rcancel");
    std::fs::File::create(root.join("video.mp4"))
        .unwrap()
        .set_len(500_000_000)
        .unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let l = link(bob.snapshot().local.tcp_port, OPEN, 200_000).await;
    let id = send(&alice, l.port, &[root.join("video.mp4")]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    bob.cancel_transfer(&id).unwrap();
    let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
    show("sender", &s);
    show("receiver", &r);
    assert_eq!(
        (s.status.as_str(), r.status.as_str()),
        ("cancelled", "cancelled")
    );
    assert!(tree(&root.join("b")).is_empty());
}

/// A file is rewritten in place (same length) while it is being sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_rewritten_while_sending_is_skipped() {
    use std::io::Write;
    let root = TestDir::new("torn");
    let db = root.join("data.db");
    std::fs::write(&db, vec![b'A'; 40_000_000]).unwrap();
    std::fs::write(root.join("z.txt"), b"other").unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let l = link(bob.snapshot().local.tcp_port, 5_000_000, 0).await;
    let id = send(&alice, l.port, &[db.clone(), root.join("z.txt")]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = std::fs::metadata(&db).unwrap().modified().unwrap();
    let mut f = std::fs::OpenOptions::new().write(true).open(&db).unwrap();
    f.write_all(&vec![b'B'; 40_000_000]).unwrap();
    drop(f);
    println!(
        "source modified time changed: {}",
        std::fs::metadata(&db).unwrap().modified().unwrap() != before
    );
    l.allow.store(OPEN, SeqCst);
    let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
    show("sender", &s);
    show("receiver", &r);
    if let Ok(got) = std::fs::read(root.join("b").join("Alice").join("data.db")) {
        let a = got.iter().filter(|b| **b == b'A').count();
        println!(
            "received data.db: {a} old bytes (A) + {} new bytes (B)",
            got.len() - a
        );
    }
    assert_eq!(
        (s.skipped_count, r.skipped_count),
        (1, 1),
        "a file that changed must be skipped"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_skipped_during_the_scan_are_listed_on_both_sides() {
    use std::os::unix::fs::PermissionsExt;
    let root = TestDir::new("scanskip");
    let docs = root.join("Docs");
    std::fs::create_dir_all(docs.join("Private")).unwrap();
    std::fs::write(docs.join("good.txt"), b"good").unwrap();
    std::fs::write(docs.join("Meeting 10:30.txt"), b"notes").unwrap();
    std::fs::write(docs.join("Private").join("p.txt"), b"p").unwrap();
    std::fs::set_permissions(docs.join("Private"), PermissionsExt::from_mode(0o000)).unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let id = send(&alice, bob.snapshot().local.tcp_port, &[docs.clone()]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
    std::fs::set_permissions(docs.join("Private"), PermissionsExt::from_mode(0o755)).unwrap();
    show("sender", &s);
    show("receiver", &r);
    println!("on receiver: {:?}", tree(&root.join("b")));
    assert_eq!(s.skipped_count, 2);
    assert_eq!(
        r.skipped_count, s.skipped_count,
        "both sides must list the skipped files"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_and_special_files_in_a_folder_are_listed_as_skipped() {
    let root = TestDir::new("silent");
    let docs = root.join("Docs");
    std::fs::create_dir_all(docs.join("$Recycle.bin")).unwrap();
    std::fs::write(docs.join("good.txt"), b"good").unwrap();
    std::fs::write(docs.join("$Recycle.bin").join("mine.txt"), b"mine").unwrap();
    std::fs::write(root.join("report.pdf"), b"real report").unwrap();
    std::fs::create_dir_all(root.join("Photos")).unwrap();
    std::os::unix::fs::symlink(root.join("report.pdf"), docs.join("report.pdf")).unwrap();
    std::os::unix::fs::symlink(root.join("Photos"), docs.join("Photos")).unwrap();
    assert!(std::process::Command::new("mkfifo")
        .arg(docs.join("pipe"))
        .status()
        .unwrap()
        .success());
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let id = send(&alice, bob.snapshot().local.tcp_port, &[docs.clone()]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
    println!("source: {:?}", tree(&docs));
    show("sender", &s);
    show("receiver", &r);
    println!("on receiver: {:?}", tree(&root.join("b")));
    assert!(
        s.skipped_count >= 3,
        "left-out items must be listed, got {}",
        s.skipped_count
    );
}

/// One file becomes a named pipe while the offer waits.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_replaced_by_a_pipe_does_not_stop_the_rest() {
    let root = TestDir::new("fifo");
    let docs = root.join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("a.log"), b"aaaa").unwrap();
    std::fs::write(docs.join("b.txt"), b"b").unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let id = send(&alice, bob.snapshot().local.tcp_port, &[docs.clone()]);
    wait_offer(&bob, &id).await;
    std::fs::remove_file(docs.join("a.log")).unwrap();
    assert!(std::process::Command::new("mkfifo")
        .arg(docs.join("a.log"))
        .status()
        .unwrap()
        .success());
    bob.respond_offer(&id, true).unwrap();
    tokio::time::sleep(Duration::from_secs(20)).await;
    let (s, r) = (view(&alice, &id), view(&bob, &id));
    println!("after 20 s:");
    show("sender", &s);
    show("receiver", &r);
    let _ = alice.cancel_transfer(&id);
    let _unblock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(docs.join("a.log"))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.status, "completed");
}

/// "Send again" triggered twice at the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn double_retry_sends_once() {
    let root = TestDir::new("retry2");
    std::fs::write(root.join("x.txt"), b"x").unwrap();
    let (alice, bob) = (
        Arc::new(start("Alice", &root.join("a")).await),
        start("Bob", &root.join("b")).await,
    );
    let port = bob.snapshot().local.tcp_port;
    let mut doubles = 0;
    for _ in 0..200 {
        let id = send(&alice, port, &[root.join("x.txt")]);
        alice.cancel_transfer(&id).unwrap();
        wait_done(&alice, &id).await;
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handle = tokio::runtime::Handle::current();
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let (a, b, i, h) = (alice.clone(), barrier.clone(), id.clone(), handle.clone());
                std::thread::spawn(move || {
                    let _g = h.enter();
                    b.wait();
                    a.retry_transfer(&i).is_ok()
                })
            })
            .collect();
        let ok = threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|o| *o)
            .count();
        doubles += (ok == 2) as usize;
        for t in alice.snapshot().transfers {
            let _ = alice.cancel_transfer(&t.id);
        }
        for t in alice.snapshot().transfers {
            wait_done(&alice, &t.id).await;
        }
        alice.clear_finished().unwrap();
    }
    println!("{doubles} of 200 double retries started two transfers");
    assert_eq!(doubles, 0);
}

/// Cancel at many different moments on a fast link, from either side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_at_every_stage() {
    let root = TestDir::new("stages");
    let docs = root.join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    for i in 0..100 {
        std::fs::write(docs.join(format!("{i:03}.txt")), vec![i as u8; 3000]).unwrap();
    }
    std::fs::File::create(docs.join("zz.bin"))
        .unwrap()
        .set_len(3_000_000_000)
        .unwrap();
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let port = bob.snapshot().local.tcp_port;
    let mut bad = Vec::new();
    for round in 0..240u64 {
        let id = send(&alice, port, &[docs.clone()]);
        let delay = Duration::from_micros(round / 4 * 700);
        if round % 4 == 3 {
            // Cancel before anyone accepted.
            tokio::time::sleep(delay / 4).await;
            alice.cancel_transfer(&id).unwrap();
            let s = wait_done(&alice, &id).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            if s.status != "cancelled" || !bob.snapshot().offers.is_empty() {
                bad.push(format!("{round} waiting {}", s.status));
            }
            continue;
        }
        wait_offer(&bob, &id).await;
        bob.respond_offer(&id, true).unwrap();
        tokio::time::sleep(delay).await;
        let side = if round % 4 == 0 { &bob } else { &alice };
        side.cancel_transfer(&id).unwrap();
        let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
        let left = tree(&root.join("b"));
        if s.status != "cancelled" || r.status != "cancelled" || !left.is_empty() {
            bad.push(format!(
                "round {round} after {delay:?}: sender {} {:?}, receiver {} {:?}, {} left",
                s.status,
                s.error,
                r.status,
                r.error,
                left.len()
            ));
        }
    }
    println!("{} of 240 bad: {bad:#?}", bad.len());
    assert!(bad.is_empty());
}

/// Linux allows "Photos" and "photos" side by side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folders_differing_by_case_account_for_every_file() {
    let root = TestDir::new("case");
    let docs = root.join("Docs");
    for d in ["Photos", "photos"] {
        std::fs::create_dir_all(docs.join(d)).unwrap();
        for i in 0..50 {
            std::fs::write(docs.join(d).join(format!("{d}-{i}.jpg")), b"jpg").unwrap();
        }
    }
    let (alice, bob) = (
        start("Alice", &root.join("a")).await,
        start("Bob", &root.join("b")).await,
    );
    let id = send(&alice, bob.snapshot().local.tcp_port, &[docs]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    let (s, r) = (wait_done(&alice, &id).await, wait_done(&bob, &id).await);
    show("sender", &s);
    show("receiver", &r);
    // The other folder is listed as one item that says so on both sides.
    for side in [&s, &r] {
        assert_eq!((side.files_done, side.skipped_count), (50, 1));
        assert!(side.skipped[0]
            .reason
            .contains("Nothing in this folder was sent"));
    }
}

/// The window says that it waits for the other device to save the files. For
/// that it has to hear that everything was sent, however fast that went.
#[tokio::test(flavor = "multi_thread")]
async fn a_quick_transfer_still_reports_that_everything_was_sent() {
    let dir = TestDir::new("allsent");
    let folder = dir.join("Notes");
    std::fs::create_dir_all(&folder).unwrap();
    for i in 0..20 {
        std::fs::write(folder.join(format!("{i}.txt")), b"short").unwrap();
    }
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let options = EngineOptions {
        settings: Settings {
            device_name: "Sender".into(),
            download_dir: dir.join("sender"),
            ..Default::default()
        },
        settings_path: None,
        tcp_port: 0,
        discovery_port: 0,
        enable_broadcast: false,
        extra_announce_targets: Vec::new(),
        device_id: None,
    };
    let on_change = Box::new(move |s: Snapshot| log.lock().unwrap().extend(s.transfers));
    let sender = Engine::start(options, on_change).await.unwrap();
    let receiver = start("Receiver", &dir.join("receiver")).await;
    let id = send(&sender, receiver.snapshot().local.tcp_port, &[folder]);
    wait_offer(&receiver, &id).await;
    receiver.respond_offer(&id, true).unwrap();
    assert_eq!(wait_done(&sender, &id).await.status, "completed");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|t| t.status == "transferring" && t.files_done == 20 && t.bytes_transferred == 100),
        "never heard that everything was sent"
    );
}
