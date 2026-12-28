//! Bulk-transfer tests: thousands of documents, files that can't be read,
//! connections that drop, and many transfers at once.

use beamdrop_lib::config::Settings;
use beamdrop_lib::engine::{Engine, EngineOptions, Snapshot, TransferView};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("beamdrop-bulk-{label}-{}", uuid::Uuid::new_v4()));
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

type Seen = Arc<Mutex<Vec<Snapshot>>>;

async fn start_watched(name: &str, download_dir: &Path, seen: Seen) -> Engine {
    let options = EngineOptions {
        settings: Settings {
            device_name: name.to_string(),
            download_dir: download_dir.to_path_buf(),
            ..Default::default()
        },
        settings_path: None,
        tcp_port: 0,
        discovery_port: 0,
        enable_broadcast: false,
        extra_announce_targets: Vec::new(),
        device_id: None,
    };
    Engine::start(options, Box::new(move |s| seen.lock().unwrap().push(s)))
        .await
        .unwrap()
}

async fn start(name: &str, download_dir: &Path) -> Engine {
    start_watched(name, download_dir, Seen::default()).await
}

async fn wait_for<T>(engine: &Engine, what: &str, check: impl Fn(&Snapshot) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let snapshot = engine.snapshot();
        if let Some(value) = check(&snapshot) {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {:#?}",
            snapshot.transfers
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_done(engine: &Engine, id: &str) -> TransferView {
    wait_for(engine, "transfer to end", |s| {
        s.transfers
            .iter()
            .find(|t| t.id == id && t.finished_at.is_some())
            .cloned()
    })
    .await
}

fn connect(from: &Engine, port: u16) -> String {
    let address = format!("127.0.0.1:{port}");
    let id = format!("manual:{address}");
    let snapshot = from.add_manual_peer(&address).unwrap();
    assert!(snapshot.peers.iter().any(|peer| peer.id == id));
    id
}

fn send(from: &Engine, peer: &str, paths: &[PathBuf]) -> String {
    let before: Vec<String> = from.snapshot().transfers.into_iter().map(|t| t.id).collect();
    let paths = paths.iter().map(|p| p.to_string_lossy().to_string()).collect();
    let snapshot = from.send_files(peer, paths).unwrap();
    let new = snapshot.transfers.into_iter().find(|t| !before.contains(&t.id));
    new.unwrap().id
}

/// The receiver uses the sender's transfer ID for both the offer and the transfer.
async fn wait_offer(engine: &Engine, id: &str) {
    wait_for(engine, "offer", |s| s.offers.iter().any(|o| o.id == id).then_some(())).await
}

fn document(index: usize) -> Vec<u8> {
    let len = match index % 10 {
        0 => 0,
        1 => 150_000 + index,
        _ => 900 + index * 7 % 20_000,
    };
    (0..len).map(|i| (i.wrapping_mul(31) ^ index.wrapping_mul(17)) as u8).collect()
}

fn write_documents(root: &Path, count: usize) {
    for index in 0..count {
        let dir = root.join(format!("Year {}", 2000 + index % 20)).join(format!("Client {}", index % 7));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("Invoice {index} – final.docx")), document(index)).unwrap();
    }
}

fn count_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| if path.is_dir() { count_files(&path) } else { 1 })
        .sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thousands_of_documents_arrive_even_when_some_cannot_be_read() {
    const COUNT: usize = 3_000;
    let root = TestDir::new("many");
    let docs = root.join("Archive");
    write_documents(&docs, COUNT);
    let dated = docs.join("a dated.pdf");
    std::fs::write(&dated, b"dated").unwrap();
    let date = UNIX_EPOCH + Duration::from_secs(1_500_000_000);
    std::fs::File::options().write(true).open(&dated).unwrap().set_modified(date).unwrap();
    // Deeper than the classic 260-character Windows path limit.
    let deep = docs.join("d".repeat(120)).join("e".repeat(120));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("deep.txt"), b"deep").unwrap();
    let vanishing = docs.join("m vanishing.txt");
    std::fs::write(&vanishing, b"soon gone").unwrap();
    let growing = docs.join("n growing.log");
    std::fs::write(&growing, vec![1u8; 200_000]).unwrap();

    let seen = Seen::default();
    let alice = start("Alice", &root.join("a")).await;
    let bob = start_watched("Bob", &root.join("b"), seen.clone()).await;
    let peer = connect(&alice, bob.snapshot().local.tcp_port);
    let id = send(&alice, &peer, &[docs.clone()]);
    wait_offer(&bob, &id).await;

    // Three files change between the offer and the transfer.
    std::fs::remove_file(&vanishing).unwrap();
    std::fs::write(&growing, vec![2u8; 300_000]).unwrap();
    #[cfg(windows)]
    let _locked = {
        use std::os::windows::fs::OpenOptionsExt;
        let path = docs.join("Year 2003").join("Client 3").join("Invoice 3 – final.docx");
        std::fs::File::options().read(true).share_mode(0).open(path).unwrap()
    };
    let unreadable = if cfg!(windows) { 3 } else { 2 };
    bob.respond_offer(&id, true).unwrap();

    let sent = wait_done(&alice, &id).await;
    let received = wait_done(&bob, &id).await;
    for side in [&sent, &received] {
        assert_eq!(side.status, "completed", "{:?}", side.error);
        assert_eq!(side.skipped_count, unreadable);
        assert_eq!(side.files_count, COUNT + 4);
        assert_eq!(side.files_done, COUNT + 4 - unreadable);
        assert_eq!(side.bytes_transferred, side.total_bytes);
        assert!(!side.can_retry);
    }
    let save = PathBuf::from(received.save_path.unwrap()).join("Archive");
    assert_eq!(count_files(save.parent().unwrap()), COUNT + 4 - unreadable);
    for index in (0..COUNT).filter(|index| !cfg!(windows) || *index != 3) {
        let path = save
            .join(format!("Year {}", 2000 + index % 20))
            .join(format!("Client {}", index % 7))
            .join(format!("Invoice {index} – final.docx"));
        assert!(std::fs::read(&path).unwrap() == document(index), "{path:?} differs");
    }
    let saved_date: SystemTime = std::fs::metadata(save.join("a dated.pdf")).unwrap().modified().unwrap();
    assert_eq!(saved_date, date);
    assert_eq!(
        std::fs::read(save.join("d".repeat(120)).join("e".repeat(120)).join("deep.txt")).unwrap(),
        b"deep"
    );

    // What the receiving UI saw: revisions only go up, the offer turns into a
    // transfer without a gap, and progress never runs backwards.
    let seen = seen.lock().unwrap();
    assert!(seen.windows(2).all(|pair| pair[0].revision < pair[1].revision));
    let mut offered = false;
    let mut done = 0;
    for snapshot in seen.iter() {
        let transfer = snapshot.transfers.iter().find(|t| t.id == id);
        let offer = snapshot.offers.iter().any(|o| o.id == id);
        assert!(!offered || offer || transfer.is_some(), "the transfer vanished from the UI");
        assert!(!(offer && transfer.is_some()), "shown as offer and transfer at once");
        offered |= offer;
        if let Some(transfer) = transfer {
            assert!(transfer.files_done >= done);
            done = transfer.files_done;
        }
    }
}

/// Forwards one connection and cuts it after `limit` bytes from the client.
async fn cutting_proxy(target: u16, limit: usize) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = tokio::net::TcpStream::connect(("127.0.0.1", target)).await.unwrap();
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();
        let back = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
        });
        let mut buffer = vec![0u8; 16 * 1024];
        let mut total = 0;
        while total < limit {
            let read = client_read.read(&mut buffer).await.unwrap_or(0);
            if read == 0 || server_write.write_all(&buffer[..read]).await.is_err() {
                break;
            }
            total += read;
        }
        back.abort();
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_the_connection_keeps_verified_files_and_can_be_retried() {
    let root = TestDir::new("cut");
    let docs = root.join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    for index in 0..40 {
        std::fs::write(docs.join(format!("{index:02}.bin")), vec![index as u8; 500_000]).unwrap();
    }
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let proxy = cutting_proxy(bob.snapshot().local.tcp_port, 10_000_000).await;
    let peer = connect(&alice, proxy);
    let id = send(&alice, &peer, &[docs]);
    wait_offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();

    let sent = wait_done(&alice, &id).await;
    let received = wait_done(&bob, &id).await;
    assert_eq!((sent.status.as_str(), received.status.as_str()), ("failed", "failed"));
    assert!(sent.can_retry && !received.can_retry);
    assert!(received.files_done > 5 && received.files_done < 40);
    assert!(received.error.unwrap().contains("were kept"));
    // Exactly the verified files are left, without partial or temporary ones.
    let save = PathBuf::from(received.save_path.unwrap());
    assert_eq!(count_files(&save), received.files_done);
    assert_eq!(std::fs::read_dir(&save).unwrap().count(), 1);
    for entry in std::fs::read_dir(save.join("Docs")).unwrap() {
        assert_eq!(entry.unwrap().metadata().unwrap().len(), 500_000);
    }

    // The proxy is gone, so the retry fails too, but as a new entry.
    let snapshot = alice.retry_transfer(&id).unwrap();
    assert_eq!(snapshot.transfers.len(), 1);
    assert_ne!(snapshot.transfers[0].id, id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_transfers_in_both_directions_at_once() {
    let root = TestDir::new("parallel");
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let to_bob = connect(&alice, bob.snapshot().local.tcp_port);
    let to_alice = connect(&bob, alice.snapshot().local.tcp_port);
    let mut jobs = Vec::new();
    for index in 0..10 {
        let docs = root.join(&format!("Batch {index}"));
        write_documents(&docs, 60);
        let (from, to, peer) = if index % 2 == 0 {
            (&alice, &bob, &to_bob)
        } else {
            (&bob, &alice, &to_alice)
        };
        jobs.push((from, to, send(from, peer, &[docs]), format!("Batch {index}")));
    }
    for (_, to, id, _) in &jobs {
        wait_offer(to, id).await;
        to.respond_offer(id, true).unwrap();
    }
    for (from, to, id, name) in &jobs {
        let sent = wait_done(from, id).await;
        let received = wait_done(to, id).await;
        assert_eq!(sent.status, "completed", "{:?}", sent.error);
        assert_eq!(received.status, "completed", "{:?}", received.error);
        assert_eq!(count_files(&Path::new(&received.save_path.unwrap()).join(name)), 60);
    }
    assert!(!alice.has_active_transfers() && !bob.has_active_transfers());
}

/// Cancelling must look like a cancellation on both laptops every time, never
/// like a network failure, whichever side presses the button.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_mid_transfer_is_clean_on_both_sides() {
    let root = TestDir::new("cancel");
    let big = root.join("video.mp4");
    std::fs::File::create(&big).unwrap().set_len(3_000_000_000).unwrap();
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let peer = connect(&alice, bob.snapshot().local.tcp_port);
    for round in 0..8 {
        let id = send(&alice, &peer, &[big.clone()]);
        wait_offer(&bob, &id).await;
        bob.respond_offer(&id, true).unwrap();
        wait_for(&bob, "data", |s| {
            s.transfers.iter().any(|t| t.id == id && t.bytes_transferred > 0).then_some(())
        })
        .await;
        let side = if round % 2 == 0 { &alice } else { &bob };
        side.cancel_transfer(&id).unwrap();
        assert_eq!(wait_done(&alice, &id).await.status, "cancelled", "sender, round {round}");
        assert_eq!(wait_done(&bob, &id).await.status, "cancelled", "receiver, round {round}");
        assert_eq!(std::fs::read_dir(root.join("b")).unwrap().count(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declined_transfer_can_be_sent_again() {
    let root = TestDir::new("retry");
    let file = root.join("contract.pdf");
    std::fs::write(&file, b"signed").unwrap();
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let peer = connect(&alice, bob.snapshot().local.tcp_port);
    let first = send(&alice, &peer, &[file]);
    wait_offer(&bob, &first).await;
    bob.respond_offer(&first, false).unwrap();
    assert_eq!(wait_done(&alice, &first).await.status, "declined");

    let second = alice.retry_transfer(&first).unwrap().transfers[0].id.clone();
    wait_offer(&bob, &second).await;
    bob.respond_offer(&second, true).unwrap();
    assert_eq!(wait_done(&alice, &second).await.status, "completed");
    assert!(alice.retry_transfer(&second).is_err());
}

/// These calls used to lock up the whole app by taking the same lock twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_commands_never_deadlock() {
    let root = TestDir::new("locks");
    let dir = root.join("a");
    let engine = Arc::new(start("Alice", &dir).await);
    let worker = engine.clone();
    let work = tokio::task::spawn_blocking(move || {
        worker.dismiss_transfer("gone").unwrap();
        worker.update_name("Alice").unwrap();
        worker.set_download_dir(&dir.to_string_lossy()).unwrap();
        worker.clear_finished().unwrap();
    });
    tokio::time::timeout(Duration::from_secs(10), work).await.expect("deadlock").unwrap();
}

/// Speed check on real sizes. Run with:
/// `cargo test --release --test bulk -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn throughput() {
    let root = TestDir::new("speed");
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let peer = connect(&alice, bob.snapshot().local.tcp_port);
    let many = root.join("Many");
    write_documents(&many, 20_000);
    let big = root.join("big.iso");
    std::fs::write(&big, vec![7u8; 1_500_000_000]).unwrap();
    for (label, path) in [("20,000 documents", many), ("one 1.5 GB file", big)] {
        let id = send(&alice, &peer, &[path]);
        wait_offer(&bob, &id).await;
        let begin = Instant::now();
        bob.respond_offer(&id, true).unwrap();
        let sent = wait_done(&alice, &id).await;
        assert_eq!(sent.status, "completed", "{:?}", sent.error);
        assert_eq!(sent.skipped_count, 0);
        let seconds = begin.elapsed().as_secs_f64();
        println!("{label}: {seconds:.1}s, {:.0} MB/s", sent.total_bytes as f64 / 1e6 / seconds);
    }
}
