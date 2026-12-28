//! End-to-end tests for the BeamDrop engine: two real engines talk over
//! loopback TCP using the same Noise handshake and wire protocol as the app.

use beamdrop_lib::config::Settings;
use beamdrop_lib::engine::{Engine, EngineOptions, Snapshot, TransferView};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("beamdrop-it-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn options(name: &str, download_dir: &Path) -> EngineOptions {
    EngineOptions {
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
    }
}

async fn start(name: &str, download_dir: &Path) -> Engine {
    Engine::start(options(name, download_dir), Box::new(|_| {}))
        .await
        .expect("engine should start")
}

async fn wait_for<T>(engine: &Engine, what: &str, mut check: impl FnMut(&Snapshot) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let snapshot = engine.snapshot();
        if let Some(value) = check(&snapshot) {
            return value;
        }
        if Instant::now() >= deadline {
            let pretty = serde_json::to_string_pretty(&snapshot).unwrap_or_default();
            panic!("timed out waiting for {what}; current snapshot:\n{pretty}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn find_transfer<'a>(snapshot: &'a Snapshot, id: &str) -> Option<&'a TransferView> {
    snapshot.transfers.iter().find(|transfer| transfer.id == id)
}

fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    out
}

/// Reserve two distinct UDP ports at once so the two test engines can never be
/// handed the same port.
fn free_udp_ports() -> (u16, u16) {
    let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    (
        first.local_addr().unwrap().port(),
        second.local_addr().unwrap().port(),
    )
}

fn dir_entries(dir: &Path) -> Vec<String> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

async fn wait_until_dir_empty(dir: &Path, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if dir_entries(dir).is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {what}; entries: {:?}", dir_entries(dir));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_peer_round_trip_saves_folder_structure_and_verifies_checksums() {
    let root = TestDir::new("roundtrip");
    let alice_dir = root.path().join("alice-downloads");
    let bob_dir = root.path().join("bob-downloads");
    let source = root.path().join("source");
    let docs = source.join("Documents");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::create_dir_all(docs.join("empty-folder")).unwrap();
    std::fs::write(docs.join("notes.txt"), b"BeamDrop notes\n").unwrap();
    let big = pseudo_random(350_000, 7);
    std::fs::write(docs.join("sub").join("data.bin"), &big).unwrap();
    std::fs::write(docs.join("empty.txt"), b"").unwrap();
    let photo = pseudo_random(1_234, 99);
    std::fs::write(source.join("photo.jpg"), &photo).unwrap();

    let alice = start("Alice Laptop", &alice_dir).await;
    let bob = start("Bob Laptop", &bob_dir).await;

    let bob_port = bob.snapshot().local.tcp_port;
    let address = format!("127.0.0.1:{bob_port}");
    let snap = alice.add_manual_peer(&address).unwrap();
    assert_eq!(snap.peers.len(), 1);
    let peer = snap.peers[0].clone();
    assert!(peer.is_manual);
    assert_eq!(peer.address, "127.0.0.1");
    assert_eq!(peer.port, bob_port);
    // Adding the same address again is idempotent.
    assert_eq!(alice.add_manual_peer(&address).unwrap().peers.len(), 1);
    // This laptop's own address is rejected.
    let own = alice.snapshot().local.direct_address;
    assert!(alice.add_manual_peer(&own).is_err());

    let started = alice
        .send_files(
            &peer.id,
            vec![
                docs.to_string_lossy().to_string(),
                source.join("photo.jpg").to_string_lossy().to_string(),
            ],
        )
        .unwrap();
    let send_id = started.transfers[0].id.clone();
    assert_eq!(started.transfers[0].direction, "send");

    // The offer shows up on Bob's laptop.
    let offer_id = wait_for(&bob, "incoming offer", |snapshot| {
        snapshot.offers.first().map(|offer| offer.id.clone())
    })
    .await;
    let offer = bob.snapshot().offers[0].clone();
    let expected_total = b"BeamDrop notes\n".len() as u64 + big.len() as u64 + photo.len() as u64;
    assert_eq!(offer.from_name, "Alice Laptop");
    assert_eq!(offer.from_address, "127.0.0.1");
    assert_eq!(offer.files_count, 4);
    assert_eq!(offer.dirs_count, 3);
    assert_eq!(offer.more_files, 0);
    assert_eq!(offer.total_bytes, expected_total);
    let preview_paths: Vec<&str> = offer.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        preview_paths,
        vec![
            "Documents/empty.txt",
            "Documents/notes.txt",
            "Documents/sub/data.bin",
            "photo.jpg"
        ]
    );
    // Nothing is written before the offer is accepted.
    assert!(!bob_dir.exists());

    // The sender is waiting for approval and learned Bob's real name.
    wait_for(&alice, "sender waiting for approval", |snapshot| {
        let waiting = find_transfer(snapshot, &send_id)
            .map(|transfer| transfer.status == "waiting")
            .unwrap_or(false);
        let renamed = snapshot
            .peers
            .iter()
            .any(|peer| peer.is_manual && peer.name == "Bob Laptop");
        (waiting && renamed).then_some(())
    })
    .await;
    // The sender record shows the real peer name as well.
    let sent_waiting = find_transfer(&alice.snapshot(), &send_id).cloned().unwrap();
    assert_eq!(sent_waiting.peer_name, "Bob Laptop");
    assert_eq!(sent_waiting.files_count, 4);
    assert_eq!(sent_waiting.total_bytes, expected_total);

    bob.respond_offer(&offer_id, true).unwrap();

    let sent = wait_for(&alice, "sender completed", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "completed")
            .cloned()
    })
    .await;
    let received = wait_for(&bob, "receiver completed", |snapshot| {
        snapshot
            .transfers
            .iter()
            .find(|transfer| transfer.direction == "receive" && transfer.status == "completed")
            .cloned()
    })
    .await;

    assert!(bob.snapshot().offers.is_empty());
    assert_eq!(sent.bytes_transferred, expected_total);
    assert_eq!(sent.total_bytes, expected_total);
    assert_eq!(sent.files_count, 4);
    assert!(sent.error.is_none());
    assert!(sent.started_at.is_some() && sent.finished_at.is_some());
    assert!(sent.save_path.is_none());

    assert_eq!(received.peer_name, "Alice Laptop");
    assert_eq!(received.bytes_transferred, expected_total);
    assert_eq!(received.total_bytes, expected_total);
    assert_eq!(received.files_count, 4);
    assert!(received.error.is_none());

    let save_path = PathBuf::from(received.save_path.clone().expect("receiver save path"));
    assert!(save_path.is_dir());
    assert_eq!(save_path.parent().unwrap(), bob_dir.as_path());
    let folder_name = save_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert_eq!(folder_name, "Alice Laptop");

    // Every file arrived intact.
    assert_eq!(
        std::fs::read(save_path.join("Documents").join("notes.txt")).unwrap(),
        b"BeamDrop notes\n"
    );
    assert_eq!(
        std::fs::read(save_path.join("Documents").join("sub").join("data.bin")).unwrap(),
        big
    );
    assert_eq!(std::fs::read(save_path.join("photo.jpg")).unwrap(), photo);
    let empty_file = std::fs::metadata(save_path.join("Documents").join("empty.txt")).unwrap();
    assert_eq!(empty_file.len(), 0);
    assert!(save_path.join("Documents").join("empty-folder").is_dir());

    // No temp folders or partial files remain.
    let mut top_level = dir_entries(&save_path);
    top_level.sort();
    assert_eq!(top_level, vec!["Documents".to_string(), "photo.jpg".to_string()]);
    let download_entries = dir_entries(&bob_dir);
    assert_eq!(download_entries, vec![folder_name]);

    // Housekeeping commands.
    assert!(bob.dismiss_transfer(&received.id).unwrap().transfers.is_empty());
    assert!(alice.cancel_transfer(&send_id).is_err());
    assert!(alice.dismiss_transfer(&send_id).unwrap().transfers.is_empty());
    assert!(alice.remove_manual_peer(&peer.id).unwrap().peers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declining_an_offer_marks_sender_declined_and_writes_nothing() {
    let root = TestDir::new("decline");
    let alice_dir = root.path().join("alice-downloads");
    let bob_dir = root.path().join("bob-downloads");
    let file = root.path().join("letter.txt");
    std::fs::write(&file, b"hello").unwrap();

    let alice = start("Alice", &alice_dir).await;
    let bob = start("Bob", &bob_dir).await;
    let peer_id = alice
        .add_manual_peer(&format!("127.0.0.1:{}", bob.snapshot().local.tcp_port))
        .unwrap()
        .peers[0]
        .id
        .clone();

    let send_id = alice
        .send_files(&peer_id, vec![file.to_string_lossy().to_string()])
        .unwrap()
        .transfers[0]
        .id
        .clone();
    let offer_id = wait_for(&bob, "incoming offer", |snapshot| {
        snapshot.offers.first().map(|offer| offer.id.clone())
    })
    .await;
    wait_for(&alice, "sender waiting", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "waiting")
            .map(|_| ())
    })
    .await;

    let after = bob.respond_offer(&offer_id, false).unwrap();
    assert!(after.offers.is_empty());
    // The offer cannot be answered twice.
    assert!(bob.respond_offer(&offer_id, true).is_err());

    let declined = wait_for(&alice, "sender declined", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "declined")
            .cloned()
    })
    .await;
    assert!(declined.error.is_none());
    assert_eq!(declined.bytes_transferred, 0);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let bob_snapshot = bob.snapshot();
    assert!(bob_snapshot.offers.is_empty());
    assert!(bob_snapshot.transfers.is_empty());
    assert!(dir_entries(&bob_dir).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_on_the_sender_while_waiting_withdraws_the_offer() {
    let root = TestDir::new("cancel-waiting");
    let alice_dir = root.path().join("alice-downloads");
    let bob_dir = root.path().join("bob-downloads");
    let file = root.path().join("report.pdf");
    std::fs::write(&file, vec![7u8; 4096]).unwrap();

    let alice = start("Alice", &alice_dir).await;
    let bob = start("Bob", &bob_dir).await;
    let peer_id = alice
        .add_manual_peer(&format!("127.0.0.1:{}", bob.snapshot().local.tcp_port))
        .unwrap()
        .peers[0]
        .id
        .clone();

    let send_id = alice
        .send_files(&peer_id, vec![file.to_string_lossy().to_string()])
        .unwrap()
        .transfers[0]
        .id
        .clone();
    wait_for(&bob, "incoming offer", |snapshot| {
        snapshot.offers.first().map(|_| ())
    })
    .await;
    wait_for(&alice, "sender waiting", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "waiting")
            .map(|_| ())
    })
    .await;

    alice.cancel_transfer(&send_id).unwrap();
    wait_for(&alice, "sender cancelled", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "cancelled")
            .map(|_| ())
    })
    .await;
    // Bob's unanswered offer disappears when the sender withdraws it.
    wait_for(&bob, "offer withdrawn", |snapshot| {
        snapshot.offers.is_empty().then_some(())
    })
    .await;
    assert!(bob.snapshot().transfers.is_empty());
    assert!(dir_entries(&bob_dir).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_on_the_receiver_mid_transfer_cleans_up_partial_files() {
    let root = TestDir::new("cancel-receiving");
    let alice_dir = root.path().join("alice-downloads");
    let bob_dir = root.path().join("bob-downloads");
    let file = root.path().join("video.bin");
    // Large enough that the transfer is still running when we press Cancel.
    std::fs::write(&file, pseudo_random(32 * 1024 * 1024, 11)).unwrap();

    let alice = start("Alice", &alice_dir).await;
    let bob = start("Bob", &bob_dir).await;
    let peer_id = alice
        .add_manual_peer(&format!("127.0.0.1:{}", bob.snapshot().local.tcp_port))
        .unwrap()
        .peers[0]
        .id
        .clone();

    let send_id = alice
        .send_files(&peer_id, vec![file.to_string_lossy().to_string()])
        .unwrap()
        .transfers[0]
        .id
        .clone();
    let offer_id = wait_for(&bob, "incoming offer", |snapshot| {
        snapshot.offers.first().map(|offer| offer.id.clone())
    })
    .await;
    bob.respond_offer(&offer_id, true).unwrap();

    // Wait until data is actually flowing, then cancel on the receiver.
    let receive_id = wait_for(&bob, "receiver transferring data", |snapshot| {
        snapshot
            .transfers
            .iter()
            .find(|transfer| {
                transfer.direction == "receive"
                    && transfer.status == "transferring"
                    && transfer.bytes_transferred > 0
            })
            .map(|transfer| transfer.id.clone())
    })
    .await;
    let snapshot = bob.cancel_transfer(&receive_id).unwrap();
    assert!(snapshot.transfers.iter().any(|transfer| transfer.id == receive_id));

    let cancelled = wait_for(&bob, "receiver cancelled", |snapshot| {
        find_transfer(snapshot, &receive_id)
            .filter(|transfer| transfer.status == "cancelled")
            .cloned()
    })
    .await;
    assert!(cancelled.save_path.is_some());
    assert!(cancelled.error.is_none());
    // The sender's folder had nothing else in it, so it was removed too.
    wait_until_dir_empty(&bob_dir, "receiver download folder to be cleaned up").await;

    // The sender learns that the receiver cancelled.
    let sender_cancelled = wait_for(&alice, "sender cancelled", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "cancelled")
            .cloned()
    })
    .await;
    assert!(sender_cancelled.error.is_none());
    assert!(dir_entries(&bob_dir).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_discovery_finds_the_peer_and_transfer_uses_pinned_key() {
    let root = TestDir::new("discovery");
    let alice_dir = root.path().join("alice-downloads");
    let bob_dir = root.path().join("bob-downloads");
    let file = root.path().join("hello.txt");
    std::fs::write(&file, b"discovered!").unwrap();

    let (port_a, port_b) = free_udp_ports();

    let mut opts_a = options("Alice", &alice_dir);
    opts_a.discovery_port = port_a;
    opts_a.enable_broadcast = false;
    opts_a.extra_announce_targets = vec![format!("127.0.0.1:{port_b}").parse::<SocketAddr>().unwrap()];
    opts_a.device_id = Some("11111111-1111-4111-8111-111111111111".to_string());

    let mut opts_b = options("Bob", &bob_dir);
    opts_b.discovery_port = port_b;
    opts_b.enable_broadcast = false;
    opts_b.extra_announce_targets = vec![format!("127.0.0.1:{port_a}").parse::<SocketAddr>().unwrap()];
    opts_b.device_id = Some("22222222-2222-4222-8222-222222222222".to_string());

    let alice = Engine::start(opts_a, Box::new(|_| {})).await.unwrap();
    let bob = Engine::start(opts_b, Box::new(|_| {})).await.unwrap();

    let alice_local = alice.snapshot().local;
    let bob_local = bob.snapshot().local;
    assert_eq!(alice_local.discovery_port, port_a);
    assert_eq!(bob_local.discovery_port, port_b);
    assert!(alice_local.direct_address.ends_with(&format!(":{}", alice_local.tcp_port)));

    let bob_peer = wait_for(&alice, "Bob to be discovered", |snapshot| {
        snapshot
            .peers
            .iter()
            .find(|peer| {
                !peer.is_manual
                    && peer.name == "Bob"
                    && peer.address == "127.0.0.1"
                    && peer.port == bob_local.tcp_port
            })
            .cloned()
    })
    .await;
    assert_eq!(bob_peer.id, "22222222-2222-4222-8222-222222222222");
    assert!(matches!(bob_peer.platform.as_str(), "windows" | "macos" | "linux"));

    // Discovery is symmetric.
    wait_for(&bob, "Alice to be discovered", |snapshot| {
        snapshot
            .peers
            .iter()
            .find(|peer| !peer.is_manual && peer.id == alice_local.id)
            .map(|_| ())
    })
    .await;

    let send_id = alice
        .send_files(&bob_peer.id, vec![file.to_string_lossy().to_string()])
        .unwrap()
        .transfers[0]
        .id
        .clone();
    let offer_id = wait_for(&bob, "incoming offer from discovered peer", |snapshot| {
        snapshot.offers.first().map(|offer| offer.id.clone())
    })
    .await;
    bob.respond_offer(&offer_id, true).unwrap();

    wait_for(&alice, "discovered transfer completed", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "completed")
            .map(|_| ())
    })
    .await;
    let received = wait_for(&bob, "receiver completed", |snapshot| {
        snapshot
            .transfers
            .iter()
            .find(|transfer| transfer.status == "completed")
            .cloned()
    })
    .await;
    let save_path = PathBuf::from(received.save_path.expect("save path"));
    assert_eq!(std::fs::read(save_path.join("hello.txt")).unwrap(), b"discovered!");

    // No duplicate peer cards from repeated announcements.
    assert_eq!(
        alice
            .snapshot()
            .peers
            .iter()
            .filter(|peer| peer.id == bob_peer.id)
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_from_one_laptop_share_a_folder_without_touching_each_other() {
    let root = TestDir::new("shared-folder");
    let bob_dir = root.path().join("bob-downloads");
    let note = root.path().join("note.txt");
    let docs = root.path().join("Docs");
    let big = root.path().join("video.bin");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::write(&big, pseudo_random(32 * 1024 * 1024, 5)).unwrap();

    let alice = start("Alice", &root.path().join("alice-downloads")).await;
    let bob = start("Bob", &bob_dir).await;
    let peer_id = alice
        .add_manual_peer(&format!("127.0.0.1:{}", bob.snapshot().local.tcp_port))
        .unwrap()
        .peers[0]
        .id
        .clone();
    let send = |paths: &[&Path]| {
        let paths = paths.iter().map(|path| path.to_string_lossy().to_string()).collect();
        let started = alice.send_files(&peer_id, paths).unwrap();
        // Oldest first.
        started.transfers.last().unwrap().id.clone()
    };
    let shared = bob_dir.join("Alice");

    for text in ["one", "two"] {
        std::fs::write(&note, text).unwrap();
        std::fs::write(docs.join("sub").join("page.txt"), text).unwrap();
        let id = send(&[&note, &docs]);
        wait_for(&bob, "offer", |s| s.offers.iter().any(|o| o.id == id).then_some(())).await;
        bob.respond_offer(&id, true).unwrap();
        let received = wait_for(&bob, "receiver completed", |s| {
            find_transfer(s, &id).filter(|t| t.status == "completed").cloned()
        })
        .await;
        assert_eq!(received.save_path.as_deref(), shared.to_str());
    }

    // Cancelling removes what that transfer brought and nothing else.
    let id = send(&[&note, &docs, &big]);
    wait_for(&bob, "offer", |s| s.offers.iter().any(|o| o.id == id).then_some(())).await;
    bob.respond_offer(&id, true).unwrap();
    wait_for(&bob, "two files saved", |s| {
        find_transfer(s, &id).filter(|t| t.files_done >= 2).map(|_| ())
    })
    .await;
    assert!(shared.join("Docs (3)").is_dir());
    bob.cancel_transfer(&id).unwrap();
    wait_for(&bob, "receiver cancelled", |s| {
        find_transfer(s, &id).filter(|t| t.status == "cancelled").map(|_| ())
    })
    .await;

    assert_eq!(dir_entries(&bob_dir), vec!["Alice".to_string()]);
    let mut entries = dir_entries(&shared);
    entries.sort();
    assert_eq!(entries, vec!["Docs", "Docs (2)", "note (2).txt", "note.txt"]);
    for (file, text) in [("note.txt", "one"), ("note (2).txt", "two")] {
        assert_eq!(std::fs::read_to_string(shared.join(file)).unwrap(), text);
    }
    for (folder, text) in [("Docs", "one"), ("Docs (2)", "two")] {
        let page = shared.join(folder).join("sub").join("page.txt");
        assert_eq!(std::fs::read_to_string(page).unwrap(), text);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sending_to_a_service_that_is_not_beamdrop_fails_cleanly() {
    let root = TestDir::new("not-beamdrop");
    let alice_dir = root.path().join("alice-downloads");
    let file = root.path().join("a.txt");
    std::fs::write(&file, b"hello").unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = stream.shutdown().await;
            // Keep the socket open briefly so the client reads the garbage.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });

    let alice = start("Alice", &alice_dir).await;
    let peer_id = alice
        .add_manual_peer(&format!("127.0.0.1:{port}"))
        .unwrap()
        .peers[0]
        .id
        .clone();
    let send_id = alice
        .send_files(&peer_id, vec![file.to_string_lossy().to_string()])
        .unwrap()
        .transfers[0]
        .id
        .clone();

    let failed = wait_for(&alice, "sender failure", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "failed")
            .cloned()
    })
    .await;
    let message = failed.error.expect("error message");
    assert!(!message.is_empty());
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receiver_reports_a_failure_when_the_download_folder_is_unusable() {
    let root = TestDir::new("bad-download-dir");
    let alice_dir = root.path().join("alice-downloads");
    // A regular file where the download directory should be.
    let blocked = root.path().join("not-a-folder");
    std::fs::write(&blocked, b"file").unwrap();
    let file = root.path().join("a.txt");
    std::fs::write(&file, b"hello").unwrap();

    let alice = start("Alice", &alice_dir).await;
    let bob = start("Bob", &blocked).await;
    let peer_id = alice
        .add_manual_peer(&format!("127.0.0.1:{}", bob.snapshot().local.tcp_port))
        .unwrap()
        .peers[0]
        .id
        .clone();
    let send_id = alice
        .send_files(&peer_id, vec![file.to_string_lossy().to_string()])
        .unwrap()
        .transfers[0]
        .id
        .clone();
    let offer_id = wait_for(&bob, "incoming offer", |snapshot| {
        snapshot.offers.first().map(|offer| offer.id.clone())
    })
    .await;
    bob.respond_offer(&offer_id, true).unwrap();

    let bob_failed = wait_for(&bob, "receiver failure", |snapshot| {
        snapshot
            .transfers
            .iter()
            .find(|transfer| transfer.status == "failed")
            .cloned()
    })
    .await;
    let bob_error = bob_failed.error.clone().expect("receiver error");
    assert!(
        bob_error.to_lowercase().contains("folder"),
        "unexpected receiver error: {bob_error}"
    );
    assert!(bob_failed.save_path.is_none());

    // The sender must not hang or claim success.
    wait_for(&alice, "sender failure", |snapshot| {
        find_transfer(snapshot, &send_id)
            .filter(|transfer| transfer.status == "failed")
            .map(|_| ())
    })
    .await;
    assert!(bob.snapshot().offers.is_empty());
}
