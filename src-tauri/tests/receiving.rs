//! Receiving: what may be saved, replaced and deleted on disk. Most of these
//! failed before the fixes they guard. The sender is played by the test itself.
#![allow(dead_code)]
use beamdrop_lib::config::Settings;
use beamdrop_lib::crypto::{SecureChannel, StaticKey};
use beamdrop_lib::engine::{Engine, EngineOptions, Snapshot, TransferView};
use beamdrop_lib::protocol::*;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

struct TestDir(PathBuf);
impl TestDir {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("adv-{label}-{}", uuid::Uuid::new_v4().simple()));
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

async fn start(name: &str, dir: &Path) -> Engine {
    Engine::start(
        EngineOptions {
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
        },
        Box::new(|_| {}),
    )
    .await
    .unwrap()
}

async fn wait_for<T>(e: &Engine, what: &str, mut check: impl FnMut(&Snapshot) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let s = e.snapshot();
        if let Some(v) = check(&s) {
            return v;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {}",
            serde_json::to_string_pretty(&s.transfers).unwrap()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
fn get(s: &Snapshot, id: &str) -> Option<TransferView> {
    s.transfers.iter().find(|t| t.id == id).cloned()
}
async fn done(e: &Engine, id: &str) -> TransferView {
    wait_for(e, "end", |s| {
        get(s, id).filter(|t| {
            ["completed", "failed", "cancelled", "declined"].contains(&t.status.as_str())
        })
    })
    .await
}
async fn files_done(e: &Engine, id: &str, n: usize) {
    wait_for(e, "files_done", |s| {
        get(s, id).filter(|t| t.files_done >= n).map(|_| ())
    })
    .await
}
fn show(t: &TransferView) -> String {
    format!(
        "status={} files_done={}/{} skipped={} error={:?} save_path={:?}",
        t.status, t.files_done, t.files_count, t.skipped_count, t.error, t.save_path
    )
}
fn tree(dir: &Path) -> Vec<String> {
    fn go(base: &Path, d: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            out.push(p.strip_prefix(base).unwrap().display().to_string());
            if e.file_type().unwrap().is_dir() {
                go(base, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    go(dir, dir, &mut out);
    out.sort();
    out
}

/// A sender that speaks the real protocol over the real SecureChannel.
struct Raw {
    ch: SecureChannel,
    id: String,
}
impl Raw {
    async fn frame(&mut self, kind: u8, payload: &[u8]) {
        let mut b = vec![kind];
        b.extend_from_slice(payload);
        self.ch.send(&b).await.unwrap();
    }
    async fn offer(to: &Engine, name: &str, files: &[(&str, u64)], dirs: &[&str]) -> Raw {
        let files = files
            .iter()
            .map(|(p, s)| FileEntry {
                path: p.to_string(),
                size: *s,
                modified: None,
            })
            .collect();
        Self::offer_entries(to, name, files, dirs).await
    }
    async fn offer_entries(to: &Engine, name: &str, files: Vec<FileEntry>, dirs: &[&str]) -> Raw {
        let port = to.snapshot().local.tcp_port;
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let key = StaticKey::generate().unwrap();
        let mut ch = SecureChannel::initiator(stream, &key, None, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(ch.recv().await.unwrap()[0], FRAME_SERVER_HELLO);
        let id = uuid::Uuid::new_v4().to_string();
        let mut raw = Raw { ch, id: id.clone() };
        let hello = ServerHello {
            version: PROTOCOL_VERSION,
            name: name.into(),
            platform: "linux".into(),
        };
        raw.frame(FRAME_SERVER_HELLO, &serde_json::to_vec(&hello).unwrap())
            .await;
        let offer = Offer {
            version: PROTOCOL_VERSION,
            transfer_id: id,
            sender_name: name.into(),
            total_bytes: files.iter().map(|f| f.size).sum(),
            files,
            dirs: dirs.iter().map(|d| d.to_string()).collect(),
            skipped: Vec::new(),
            skipped_count: 0,
        };
        let json = serde_json::to_vec(&offer).unwrap();
        let n = json.chunks(OFFER_CHUNK_SIZE).count();
        for (i, c) in json.chunks(OFFER_CHUNK_SIZE).enumerate() {
            let mut p = vec![(i + 1 == n) as u8];
            p.extend_from_slice(c);
            raw.frame(FRAME_OFFER_CHUNK, &p).await;
        }
        let id = raw.id.clone();
        wait_for(to, "offer", |s| {
            s.offers.iter().any(|o| o.id == id).then_some(())
        })
        .await;
        raw
    }
    async fn accept(&mut self, to: &Engine) -> (u8, String) {
        to.respond_offer(&self.id, true).unwrap();
        self.next().await
    }
    async fn next(&mut self) -> (u8, String) {
        let f = tokio::time::timeout(Duration::from_secs(40), self.ch.recv())
            .await
            .unwrap()
            .unwrap();
        (f[0], String::from_utf8_lossy(&f[1..]).to_string())
    }
    async fn file(&mut self, data: &[u8]) {
        for c in data.chunks(DATA_CHUNK_SIZE) {
            self.frame(FRAME_DATA, c).await;
        }
        self.frame(FRAME_FILE_END, blake3::hash(data).as_bytes())
            .await;
    }
    async fn complete(&mut self) -> (u8, String) {
        self.frame(FRAME_COMPLETE, &[]).await;
        self.next().await
    }
}

/// A file the user puts in the received folder while the transfer runs.
#[tokio::test(flavor = "multi_thread")]
async fn nested_file_never_replaces_an_existing_one() {
    let d = TestDir::new("overwrite");
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(
        &bob,
        "Alice",
        &[("Docs/a.txt", 5), ("Docs/notes.txt", 5)],
        &["Docs"],
    )
    .await;
    s.accept(&bob).await;
    s.file(b"AAAAA").await;
    files_done(&bob, &s.id, 1).await;
    let mine = d.path().join("Alice/Docs/notes.txt");
    std::fs::write(&mine, b"the user's own notes").unwrap();
    s.file(b"BBBBB").await;
    println!("reply={:?}", s.complete().await);
    println!("{}", show(&done(&bob, &s.id).await));
    println!("tree={:?}", tree(d.path()));
    assert_eq!(
        String::from_utf8_lossy(&std::fs::read(&mine).unwrap()),
        "the user's own notes"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_keeps_a_file_the_user_added_to_the_folder() {
    let d = TestDir::new("cancel-foreign");
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(
        &bob,
        "Alice",
        &[("Docs/a.txt", 5), ("Docs/b.txt", 5)],
        &["Docs"],
    )
    .await;
    s.accept(&bob).await;
    s.file(b"AAAAA").await;
    files_done(&bob, &s.id, 1).await;
    let mine = d.path().join("Alice/Docs/mine.txt");
    std::fs::write(&mine, b"mine").unwrap();
    bob.cancel_transfer(&s.id).unwrap();
    println!("sender got {:?}", s.next().await);
    drop(s.ch);
    println!("{}", show(&done(&bob, &s.id).await));
    println!("tree={:?}", tree(d.path()));
    assert!(mine.exists(), "the user's own file was deleted by Cancel");
}

/// Same through the failure path, before any file finished.
#[tokio::test(flavor = "multi_thread")]
async fn connection_loss_keeps_a_file_the_user_added() {
    let d = TestDir::new("fail-foreign");
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(&bob, "Alice", &[("Docs/a.txt", 5)], &["Docs"]).await;
    s.accept(&bob).await;
    let id = s.id.clone();
    let mine = d.path().join("Alice/Docs/mine.txt");
    std::fs::write(&mine, b"mine").unwrap();
    drop(s);
    println!("{}", show(&done(&bob, &id).await));
    println!("tree={:?}", tree(d.path()));
    assert!(
        mine.exists(),
        "the user's own file was deleted after a lost connection"
    );
}

/// Two transfers from the same sender; the user moves the first photo away.
#[tokio::test(flavor = "multi_thread")]
async fn cancel_does_not_delete_another_transfers_file() {
    let d = TestDir::new("cancel-other");
    let bob = start("Bob", d.path()).await;
    let mut a = Raw::offer(&bob, "Alice", &[("photo.jpg", 5), ("z.bin", 5)], &[]).await;
    a.accept(&bob).await;
    a.file(b"FIRST").await;
    files_done(&bob, &a.id, 1).await;
    let photo = d.path().join("Alice/photo.jpg");
    std::fs::rename(&photo, d.path().join("moved.jpg")).unwrap();
    let mut b = Raw::offer(&bob, "Alice", &[("photo.jpg", 6)], &[]).await;
    b.accept(&bob).await;
    b.file(b"SECOND").await;
    println!("B ack={:?}", b.complete().await);
    println!("B {}", show(&done(&bob, &b.id).await));
    bob.cancel_transfer(&a.id).unwrap();
    a.next().await;
    drop(a.ch);
    println!("A {}", show(&done(&bob, &a.id).await));
    println!("tree={:?}", tree(d.path()));
    assert!(photo.exists(), "cancelling A deleted B's completed file");
}

/// Cancel pressed while the receiver is winding down a failure.
#[tokio::test(flavor = "multi_thread")]
async fn accepted_cancel_is_honoured_during_failure_wind_down() {
    let d = TestDir::new("cancel-late");
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(&bob, "Alice", &[("a.txt", 5), ("b.txt", 5)], &[]).await;
    s.accept(&bob).await;
    s.file(b"AAAAA").await;
    files_done(&bob, &s.id, 1).await;
    s.frame(FRAME_ERROR, b"sender broke").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    println!(
        "before cancel: {}",
        show(&get(&bob.snapshot(), &s.id).unwrap())
    );
    let r = bob.cancel_transfer(&s.id);
    println!(
        "cancel_transfer -> {}",
        if r.is_ok() {
            "Ok".into()
        } else {
            r.err().unwrap()
        }
    );
    let t = done(&bob, &s.id).await;
    println!("{}", show(&t));
    println!("tree={:?}", tree(d.path()));
    assert_eq!(t.status, "cancelled");
}

/// Links inside the sender's folder, live and dangling, for file and folder.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn symlinks_inside_sender_folder_are_not_followed() {
    let d = TestDir::new("symlink-in");
    let (dl, out) = (d.path().join("dl"), d.path().join("outside"));
    std::fs::create_dir_all(dl.join("Alice")).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(&out, dl.join("Alice/Docs")).unwrap();
    std::os::unix::fs::symlink(out.join("dangling"), dl.join("Alice/a.txt")).unwrap();
    let bob = start("Bob", &dl).await;
    let mut s = Raw::offer(&bob, "Alice", &[("Docs/x", 5), ("a.txt", 5)], &[]).await;
    s.accept(&bob).await;
    s.file(b"AAAAA").await;
    s.file(b"AAAAA").await;
    println!("{:?}", s.complete().await);
    println!("tree={:?}", tree(&dl));
    assert!(tree(&out).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn file_with_the_senders_name() {
    let d = TestDir::new("name-file");
    std::fs::write(d.path().join("Alice"), b"a file").unwrap();
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(&bob, "Alice", &[("a.txt", 5)], &[]).await;
    let reply = s.accept(&bob).await;
    println!("reply={reply:?}");
    drop(s.ch);
    println!("{}", show(&done(&bob, &s.id).await));
    assert_eq!(
        reply.0, FRAME_DECISION,
        "transfer refused because a file has the sender's name"
    );
}

/// The limit on folders also counts those that only a file's path mentions.
#[tokio::test(flavor = "multi_thread")]
async fn folder_limit_applies_to_every_folder_created() {
    let entries = |depth: usize| -> Vec<FileEntry> {
        (0..600)
            .map(|i| FileEntry {
                path: format!("r/{i}/{}f", "a/".repeat(depth)),
                size: 0,
                modified: None,
            })
            .collect()
    };
    let offer = |files| Offer {
        version: PROTOCOL_VERSION,
        transfer_id: uuid::Uuid::new_v4().to_string(),
        sender_name: "Alice".into(),
        files,
        dirs: Vec::new(),
        total_bytes: 0,
        skipped: Vec::new(),
        skipped_count: 0,
    };
    assert!(validate_offer(&offer(entries(80))).is_ok());
    assert!(validate_offer(&offer(entries(99)))
        .unwrap_err()
        .contains("too many folders"));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_keeps_an_empty_folder_that_was_there_before() {
    let d = TestDir::new("empty-folder");
    std::fs::create_dir_all(d.path().join("Alice")).unwrap();
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(&bob, "Alice", &[("a.txt", 5)], &[]).await;
    s.accept(&bob).await;
    bob.cancel_transfer(&s.id).unwrap();
    s.next().await;
    drop(s.ch);
    println!("{}", show(&done(&bob, &s.id).await));
    assert!(
        d.path().join("Alice").exists(),
        "a folder that existed before was deleted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn record_matches_disk_when_folder_disappears() {
    let d = TestDir::new("gone");
    let dl = d.path().join("dl");
    let bob = start("Bob", &dl).await;
    let mut s = Raw::offer(&bob, "Alice", &[("a.txt", 5), ("b.txt", 5)], &[]).await;
    s.accept(&bob).await;
    s.file(b"AAAAA").await;
    files_done(&bob, &s.id, 1).await;
    std::fs::remove_dir_all(&dl).unwrap();
    s.file(b"BBBBB").await;
    println!("sender got {:?}", s.next().await);
    drop(s.ch);
    let t = done(&bob, &s.id).await;
    println!("{}", show(&t));
    println!("tree={:?}", tree(d.path()));
    assert!(
        !t.error.unwrap().contains("were kept"),
        "record says files were kept, disk has none"
    );
}

/// Send the same two files twice; returns the status of the second transfer.
async fn send_twice(name: &str) -> TransferView {
    let d = TestDir::new("twice");
    let bob = start("Bob", d.path()).await;
    let mut last = None;
    println!("name is {} bytes", name.len());
    for i in 1..=2 {
        let mut s = Raw::offer(&bob, "Alice", &[(name, 5), ("zz-other.txt", 5)], &[]).await;
        s.accept(&bob).await;
        s.file(b"AAAAA").await;
        s.file(b"BBBBB").await;
        println!("send {i}: reply={:?}", s.complete().await);
        let id = s.id.clone();
        drop(s);
        let t = done(&bob, &id).await;
        println!(
            "send {i}: status={} files_done={}/{}",
            t.status, t.files_done, t.files_count
        );
        last = Some(t);
    }
    println!("entries on disk={}", tree(&d.path().join("Alice")).len());
    last.unwrap()
}
#[tokio::test(flavor = "multi_thread")]
async fn multibyte_name_can_be_received_twice() {
    // 253 bytes and 87 UTF-16 units: legal on ext4, NTFS and APFS.
    assert_eq!(
        send_twice(&format!("{}.txt", "写".repeat(83))).await.status,
        "completed"
    );
}
#[tokio::test(flavor = "multi_thread")]
async fn long_extension_can_be_received_twice() {
    // 254 ASCII characters whose last dot comes early.
    assert_eq!(
        send_twice(&format!("1. {}", "x".repeat(251))).await.status,
        "completed"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn cancel_reports_files_it_could_not_delete() {
    use std::os::unix::fs::PermissionsExt;
    let d = TestDir::new("undeletable");
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(&bob, "Alice", &[("Docs/a.txt", 5), ("Docs/b.txt", 5)], &[]).await;
    s.accept(&bob).await;
    s.file(b"AAAAA").await;
    files_done(&bob, &s.id, 1).await;
    let docs = d.path().join("Alice/Docs");
    std::fs::set_permissions(&docs, std::fs::Permissions::from_mode(0o555)).unwrap();
    bob.cancel_transfer(&s.id).unwrap();
    s.next().await;
    drop(s.ch);
    let t = done(&bob, &s.id).await;
    println!("{}", show(&t));
    let left = tree(d.path());
    println!("tree={left:?}");
    std::fs::set_permissions(&docs, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        left.is_empty() || t.error.is_some(),
        "cancelled without a word, files remain"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn extreme_modified_times() {
    let d = TestDir::new("dates");
    let bob = start("Bob", d.path()).await;
    let files: Vec<FileEntry> = [0u64, 1, i64::MAX as u64, u64::MAX, 253_402_300_800_000]
        .iter()
        .enumerate()
        .map(|(i, m)| FileEntry {
            path: format!("{i}.txt"),
            size: 5,
            modified: Some(*m),
        })
        .collect();
    let mut s = Raw::offer_entries(&bob, "Alice", files, &[]).await;
    s.accept(&bob).await;
    for _ in 0..5 {
        s.file(b"AAAAA").await;
    }
    println!("{:?}", s.complete().await);
    let t = done(&bob, &s.id).await;
    println!("{}", show(&t));
    for i in 0..5 {
        println!(
            "{i}: {:?}",
            std::fs::metadata(d.path().join(format!("Alice/{i}.txt")))
                .unwrap()
                .modified()
        );
    }
    assert_eq!(t.status, "completed");
}

/// Same sender: one transfer is withdrawn while another is being accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_one_never_fails_another_being_accepted() {
    let d = TestDir::new("race");
    let bob = std::sync::Arc::new(start("Bob", d.path()).await);
    let mut bad = Vec::new();
    let until = Instant::now() + Duration::from_secs(4);
    let mut rounds = 0u64;
    while Instant::now() < until && bad.len() < 3 {
        rounds += 1;
        let mut a = Raw::offer(&bob, "Alice", &[("a.txt", 5)], &[]).await;
        let mut b = Raw::offer(&bob, "Alice", &[("b.txt", 5)], &[]).await;
        a.accept(&bob).await;
        a.frame(FRAME_CANCEL, &[]).await;
        let t = Instant::now();
        while t.elapsed() < Duration::from_micros((rounds % 60) * 10) {
            std::hint::spin_loop();
        }
        let reply = b.accept(&bob).await;
        if reply.0 != FRAME_DECISION {
            bad.push(format!("round {rounds}: {reply:?}"));
        } else {
            b.frame(FRAME_CANCEL, &[]).await;
        }
        drop(b.ch);
        done(&bob, &a.id).await;
        done(&bob, &b.id).await;
        bob.clear_finished().unwrap();
    }
    println!("rounds={rounds} bad={bad:?}");
    assert!(bad.is_empty());
}

/// Hostile frame orders: none may panic, hang, or leave files behind.
#[tokio::test(flavor = "multi_thread")]
async fn hostile_frame_orders() {
    let zero = blake3::hash(b"").as_bytes().to_vec();
    let good = blake3::hash(b"AAAAA").as_bytes().to_vec();
    let cases: Vec<(&str, Vec<(u8, Vec<u8>)>)> = vec![
        ("complete at once", vec![(FRAME_COMPLETE, vec![])]),
        ("end without data", vec![(FRAME_FILE_END, zero)]),
        ("too much data", vec![(FRAME_DATA, vec![0; 6])]),
        (
            "complete mid-file",
            vec![(FRAME_DATA, vec![0; 5]), (FRAME_COMPLETE, vec![])],
        ),
        (
            "wrong hash",
            vec![(FRAME_DATA, vec![0; 5]), (FRAME_FILE_END, good)],
        ),
        (
            "short hash",
            vec![(FRAME_DATA, vec![0; 5]), (FRAME_FILE_END, vec![1])],
        ),
        ("second offer", vec![(FRAME_OFFER_CHUNK, vec![1])]),
        (
            "skip beyond end",
            vec![(FRAME_FILE_SKIP, vec![]), (FRAME_FILE_SKIP, vec![])],
        ),
        (
            "data after skip",
            vec![(FRAME_FILE_SKIP, vec![]), (FRAME_DATA, vec![1])],
        ),
        ("unknown", vec![(0x7f, vec![])]),
        (
            "empty data, skip, ping, gone",
            vec![
                (FRAME_DATA, vec![]),
                (FRAME_FILE_SKIP, vec![0xff; 3]),
                (FRAME_PING, vec![]),
            ],
        ),
    ];
    for (what, frames) in cases {
        let d = TestDir::new("order");
        let bob = start("Bob", d.path()).await;
        let mut s = Raw::offer(&bob, "Alice", &[("D/a.txt", 5)], &[]).await;
        s.accept(&bob).await;
        for (k, p) in frames {
            let _ = s.ch.send(&[&[k][..], &p].concat()).await;
        }
        let id = s.id.clone();
        drop(s);
        let t = done(&bob, &id).await;
        println!("{what}: {} tree={:?}", show(&t), tree(d.path()));
        assert_eq!(t.status, "failed", "{what}");
        assert!(tree(d.path()).is_empty(), "{what}");
    }
}

/// An entry of the sender's folder is taken by a read-only folder.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn read_only_download_folder() {
    use std::os::unix::fs::PermissionsExt;
    let d = TestDir::new("readonly");
    let alice = d.path().join("Alice");
    std::fs::create_dir_all(&alice).unwrap();
    std::fs::set_permissions(&alice, std::fs::Permissions::from_mode(0o555)).unwrap();
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(&bob, "Alice", &[("a.txt", 5)], &[]).await;
    let t0 = Instant::now();
    println!("reply={:?}", s.accept(&bob).await);
    drop(s.ch);
    let t = done(&bob, &s.id).await;
    println!("{} after {:?}", show(&t), t0.elapsed());
    println!("tree={:?}", tree(d.path()));
    assert_eq!(t.status, "failed");
    assert!(
        alice.exists(),
        "the user's read-only folder was removed by a transfer that never started"
    );
}

/// Run with `ulimit -n 1024`, the usual soft limit for a Linux desktop app.
#[tokio::test(flavor = "multi_thread")]
async fn cancel_deletes_deep_folders() {
    let d = TestDir::new("deep");
    let bob = start("Bob", d.path()).await;
    let mut open = Vec::new();
    for i in 0..3 {
        let deep = format!("r{i}/{}", "a/".repeat(490));
        let (x, y) = (format!("{deep}x"), format!("{deep}y"));
        let mut s = Raw::offer(&bob, "Alice", &[(&x, 5), (&y, 5)], &[]).await;
        s.accept(&bob).await;
        s.file(b"AAAAA").await;
        files_done(&bob, &s.id, 1).await;
        open.push(s);
    }
    for s in &open {
        bob.cancel_transfer(&s.id).unwrap();
    }
    for mut s in open {
        s.next().await;
        let id = s.id.clone();
        drop(s);
        println!("{}", show(&done(&bob, &id).await));
    }
    let left = tree(d.path());
    println!(
        "entries left={} files left={}",
        left.len(),
        left.iter().filter(|p| p.ends_with('x')).count()
    );
    assert!(left.is_empty(), "cancelled, but files are still on disk");
}

/// Run with LD_PRELOAD=nfc_shim.so, which makes the composed and decomposed
/// spelling of e-acute name the same file, as APFS and casefolded f2fs/ext4 do.
#[tokio::test(flavor = "multi_thread")]
async fn names_that_differ_only_in_unicode_form() {
    let d = TestDir::new("nfc");
    let bob = start("Bob", d.path()).await;
    let mut s = Raw::offer(
        &bob,
        "Alice",
        &[("Docs/caf\u{e9}.txt", 5), ("Docs/cafe\u{301}.txt", 5)],
        &[],
    )
    .await;
    s.accept(&bob).await;
    s.file(b"FIRST").await;
    s.file(b"OTHER").await;
    println!("{:?}", s.complete().await);
    let t = done(&bob, &s.id).await;
    println!("{}", show(&t));
    let files: Vec<_> = tree(d.path())
        .into_iter()
        .filter(|p| p.ends_with(".txt"))
        .collect();
    println!("files on disk={files:?}");
    assert_eq!(
        files.len(),
        t.files_done,
        "the record counts files that were overwritten"
    );
}

/// A file list arrives before anyone has pressed Accept. Strangers sending huge
/// ones together must not be able to use up the memory.
#[tokio::test(flavor = "multi_thread")]
async fn unanswered_file_lists_share_one_memory_limit() {
    let d = TestDir::new("memory");
    let bob = start("Bob", d.path()).await;
    let port = bob.snapshot().local.tcp_port;
    let mut open = Vec::new();
    let mut refused = 0;
    for _ in 0..4 {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let key = StaticKey::generate().unwrap();
        let mut ch = SecureChannel::initiator(stream, &key, None, Duration::from_secs(5)).await.unwrap();
        ch.recv().await.unwrap();
        let hello = ServerHello { version: PROTOCOL_VERSION, name: "Mallory".into(), platform: "linux".into() };
        ch.send(&[&[FRAME_SERVER_HELLO][..], &serde_json::to_vec(&hello).unwrap()].concat()).await.unwrap();
        // 60 MB, without ever sending the last part.
        let chunk = [&[FRAME_OFFER_CHUNK, 0][..], &vec![b' '; OFFER_CHUNK_SIZE]].concat();
        for _ in 0..60_000_000 / OFFER_CHUNK_SIZE {
            if ch.peer_has_data() || ch.send(&chunk).await.is_err() {
                break;
            }
        }
        if let Ok(reply) = tokio::time::timeout(Duration::from_millis(500), ch.recv()).await {
            assert_eq!(reply.unwrap()[0], FRAME_ERROR);
            refused += 1;
        }
        open.push(ch);
    }
    assert_eq!(refused, 2, "128 MB hold two lists of 60 MB");
}
