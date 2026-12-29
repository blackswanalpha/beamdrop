//! The engine's own state: nearby devices, settings, speed and wording. Most of
//! these failed before the fixes they guard.
use beamdrop_lib::config::Settings;
use beamdrop_lib::discovery::build_packet;
use beamdrop_lib::engine::{Engine, EngineOptions, Snapshot, TransferView};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

struct TestDir(PathBuf);
impl TestDir {
    fn new(l: &str) -> Self {
        let d = std::env::temp_dir().join(format!("adv-{l}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        TestDir(d)
    }
    fn join(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn opts(name: &str, dl: &Path) -> EngineOptions {
    EngineOptions {
        settings: Settings {
            device_name: name.into(),
            download_dir: dl.into(),
            ..Default::default()
        },
        settings_path: None,
        tcp_port: 0,
        discovery_port: 0,
        enable_broadcast: false,
        extra_announce_targets: vec![],
        device_id: None,
    }
}
/// Discovery on, but announcing only to a loopback port. An empty target list with broadcast off sends nothing.
async fn start(name: &str, dl: &Path) -> Engine {
    Engine::start(opts(name, dl), Box::new(|_| {}))
        .await
        .unwrap()
}
fn udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
fn tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn wait_for<T>(
    e: &Engine,
    what: &str,
    secs: u64,
    check: impl Fn(&Snapshot) -> Option<T>,
) -> T {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        let s = e.snapshot();
        if let Some(v) = check(&s) {
            return v;
        }
        assert!(
            Instant::now() < end,
            "timed out waiting for {what}: {:#?} {:#?}",
            s.peers,
            s.transfers
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
async fn done(e: &Engine, id: &str) -> TransferView {
    wait_for(e, "end", 40, |s| {
        s.transfers
            .iter()
            .find(|t| t.id == id && t.finished_at.is_some())
            .cloned()
    })
    .await
}
fn connect(from: &Engine, port: u16) -> String {
    from.add_manual_peer(&format!("127.0.0.1:{port}")).unwrap();
    format!("manual:127.0.0.1:{port}")
}
fn send(from: &Engine, peer: &str, p: &Path) -> String {
    let before: Vec<String> = from
        .snapshot()
        .transfers
        .into_iter()
        .map(|t| t.id)
        .collect();
    let s = from
        .send_files(peer, vec![p.to_string_lossy().into()])
        .unwrap();
    s.transfers
        .into_iter()
        .find(|t| !before.contains(&t.id))
        .unwrap()
        .id
}
async fn offer(e: &Engine, id: &str) {
    wait_for(e, "offer", 40, |s| {
        s.offers.iter().any(|o| o.id == id).then_some(())
    })
    .await
}
fn count(d: &Path) -> usize {
    std::fs::read_dir(d)
        .map(|r| {
            r.map(|e| e.unwrap().path())
                .map(|p| if p.is_dir() { count(&p) } else { 1 })
                .sum()
        })
        .unwrap_or(0)
}
fn peers(s: &Snapshot) -> Vec<String> {
    s.peers
        .iter()
        .map(|p| format!("{} {}:{} manual={}", p.name, p.address, p.port, p.is_manual))
        .collect()
}

/// Proxy whose client-to-server direction can be paused and rate limited (bytes/s, 0 = unlimited).
async fn gated_proxy(target: u16, paused: Arc<AtomicBool>, rate: usize) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let s = tokio::net::TcpStream::connect(("127.0.0.1", target))
                .await
                .unwrap();
            let (mut cr, mut cw) = c.into_split();
            let (mut sr, mut sw) = s.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut sr, &mut cw).await;
                let _ = cw.shutdown().await;
            });
            let paused = paused.clone();
            tokio::spawn(async move {
                let mut b = vec![0u8; 16 * 1024];
                loop {
                    while paused.load(SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    let n = cr.read(&mut b).await.unwrap_or(0);
                    if n == 0 || sw.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                    if rate > 0 {
                        tokio::time::sleep(Duration::from_secs_f64(n as f64 / rate as f64)).await;
                    }
                }
                let _ = sw.shutdown().await;
            });
        }
    });
    port
}

/// Bob quits and reopens BeamDrop on the fixed port. Alice must be able to reach him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarted_peer() {
    let root = TestDir::new("restart");
    let f = root.join("a.txt");
    std::fs::write(&f, b"hello").unwrap();
    let (ua, ub, tb) = (udp_port(), udp_port(), tcp_port());
    let mut oa = opts("Alice", &root.join("a"));
    oa.discovery_port = ua;
    let alice = Engine::start(oa, Box::new(|_| {})).await.unwrap();
    let bob_opts = || {
        let mut o = opts("Bob", &root.join("b"));
        o.discovery_port = ub;
        o.tcp_port = tb;
        o.extra_announce_targets = vec![SocketAddr::from(([127, 0, 0, 1], ua))];
        o
    };
    let bob = Engine::start(bob_opts(), Box::new(|_| {})).await.unwrap();
    let old = wait_for(&alice, "bob", 10, |s| s.peers.first().map(|p| p.id.clone())).await;
    let id = send(&alice, &old, &f);
    offer(&bob, &id).await;
    bob.respond_offer(&id, false).unwrap();
    done(&alice, &id).await;
    drop(bob);
    // The aborted accept loop closes its listener shortly after.
    let restarted = Instant::now();
    let bob = loop {
        let b = Engine::start(bob_opts(), Box::new(|_| {})).await.unwrap();
        if b.snapshot().local.tcp_port == tb {
            break b;
        }
        assert!(restarted.elapsed() < Duration::from_secs(5));
        drop(b);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let new = bob.snapshot().local.id;
    wait_for(&alice, "new bob", 10, |s| {
        s.peers.iter().any(|p| p.id == new).then_some(())
    })
    .await;
    println!(
        "Alice's peer list after Bob restarted: {:#?}",
        peers(&alice.snapshot())
    );
    let retried = alice.retry_transfer(&id).unwrap().transfers[0].id.clone();
    let t = wait_for(&alice, "retry result", 20, |s| {
        s.transfers
            .iter()
            .find(|t| t.id == retried && (t.status == "waiting" || t.finished_at.is_some()))
            .cloned()
    })
    .await;
    println!(
        "Send again, {:?} after restart: status={} error={:?}",
        restarted.elapsed(),
        t.status,
        t.error
    );
    let gone = wait_for(&alice, "old card gone", 30, |s| {
        (!s.peers.iter().any(|p| p.id == old)).then_some(restarted.elapsed())
    })
    .await;
    println!("old card disappeared after {gone:?}");
    assert_eq!(
        t.status, "waiting",
        "Send again must reach the restarted laptop"
    );
}

/// The original laptop is gone and two others share its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_with_shared_names() {
    let root = TestDir::new("names");
    let f = root.join("secret.txt");
    std::fs::write(&f, b"hello").unwrap();
    let ua = udp_port();
    let mut oa = opts("Alice", &root.join("a"));
    oa.discovery_port = ua;
    let alice = Engine::start(oa, Box::new(|_| {})).await.unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let say = |id: &str, port: u16, key: u8| {
        sock.send_to(
            &build_packet(id, "My Laptop", port, &[key; 32], "linux"),
            ("127.0.0.1", ua),
        )
        .unwrap();
    };
    let ids: Vec<String> = (0..3).map(|_| uuid::Uuid::new_v4().to_string()).collect();
    say(&ids[0], 9, 1);
    let p = wait_for(&alice, "peer", 5, |s| s.peers.first().map(|p| p.id.clone())).await;
    let id = send(&alice, &p, &f);
    let first = done(&alice, &id).await;
    println!("first: {:?}", first.error);
    let end = Instant::now() + Duration::from_secs(18);
    while Instant::now() < end {
        say(&ids[1], 10, 2);
        say(&ids[2], 11, 3);
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    println!("nearby now: {:#?}", peers(&alice.snapshot()));
    let e = alice.retry_transfer(&id).unwrap_err();
    println!("Send again says: {e}");
    assert!(
        !e.contains("isn't nearby"),
        "two laptops with that name are nearby"
    );
}

/// A phone emulator on this computer: its announcements arrive from this computer's own
/// address, with the port BeamDrop has here too. Whoever sends there reaches themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_address_is_no_device() {
    let root = TestDir::new("own-address");
    let ua = udp_port();
    let mut oa = opts("Alice", &root.join("a"));
    oa.discovery_port = ua;
    let alice = Engine::start(oa, Box::new(|_| {})).await.unwrap();
    let own = alice.snapshot().local.tcp_port;
    let say = |from: &str, name: &str, port: u16| {
        let id = uuid::Uuid::new_v4().to_string();
        std::net::UdpSocket::bind((from, 0))
            .unwrap()
            .send_to(&build_packet(&id, name, port, &[1; 32], "android"), ("127.0.0.1", ua))
            .unwrap();
    };
    say("127.0.0.1", "Phone here", own);
    // The network card's address, for a machine that has one.
    if let Some(card) = alice.snapshot().local.addresses.first() {
        say(card, "Phone on the card", own);
    }
    // Another copy on this computer has a port of its own, and is a device.
    say("127.0.0.1", "Other copy", other_port(own));
    wait_for(&alice, "the other copy", 5, |s| {
        s.peers.iter().any(|p| p.name == "Other copy").then_some(())
    })
    .await;
    assert_eq!(peers(&alice.snapshot()).len(), 1, "{:?}", peers(&alice.snapshot()));
}
fn other_port(own: u16) -> u16 {
    if own == 9 { 10 } else { 9 }
}

/// Same laptop, two network cards on the LAN: announcements arrive from two addresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_addresses_flap() {
    let root = TestDir::new("flap");
    let ua = udp_port();
    let n = Arc::new(AtomicUsize::new(0));
    let m = n.clone();
    let mut oa = opts("Alice", &root.join("a"));
    oa.discovery_port = ua;
    let alice = Engine::start(
        oa,
        Box::new(move |_| {
            m.fetch_add(1, SeqCst);
        }),
    )
    .await
    .unwrap();
    alice.add_manual_peer("127.0.0.2:5000").unwrap();
    let (s1, s2) = (
        std::net::UdpSocket::bind("127.0.0.2:0").unwrap(),
        std::net::UdpSocket::bind("127.0.0.3:0").unwrap(),
    );
    let pkt = build_packet(
        &uuid::Uuid::new_v4().to_string(),
        "Bob",
        5000,
        &[1; 32],
        "linux",
    );
    let mut lists = vec![];
    let before = n.load(SeqCst);
    for _ in 0..4 {
        for s in [&s1, &s2] {
            s.send_to(&pkt, ("127.0.0.1", ua)).unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            lists.push(peers(&alice.snapshot()));
        }
    }
    for l in &lists {
        println!("{l:?}");
    }
    println!(
        "snapshots published for 8 identical announcements: {}",
        n.load(SeqCst) - before
    );
    assert!(
        lists.windows(2).all(|w| w[0] == w[1]),
        "the list must not alternate"
    );
}

/// The Wi-Fi stalls for a few seconds, the sender presses Cancel, the Wi-Fi comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_during_a_stall() {
    let root = TestDir::new("cancelstall");
    let docs = root.join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    for i in 0..60 {
        std::fs::write(docs.join(format!("{i:02}.bin")), vec![i as u8; 1_000_000]).unwrap();
    }
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let paused = Arc::new(AtomicBool::new(false));
    let port = gated_proxy(bob.snapshot().local.tcp_port, paused.clone(), 20_000_000).await;
    let peer = connect(&alice, port);
    let id = send(&alice, &peer, &docs);
    offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    wait_for(&bob, "5 files", 20, |s| {
        (s.transfers[0].files_done >= 5).then_some(())
    })
    .await;
    paused.store(true, SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = alice.snapshot().transfers[0].clone();
    println!(
        "stalled, Alice at {}/{} bytes; she presses Cancel",
        before.bytes_transferred, before.total_bytes
    );
    alice.cancel_transfer(&id).unwrap();
    let a = done(&alice, &id).await;
    paused.store(false, SeqCst);
    let b = done(&bob, &id).await;
    println!(
        "Alice: {} | Bob: {} error={:?} | files on Bob's disk: {}",
        a.status,
        b.status,
        b.error,
        count(&root.join("b"))
    );
    assert_eq!(
        (b.status.as_str(), count(&root.join("b"))),
        ("cancelled", 0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_speed() {
    let root = TestDir::new("stall");
    let f = root.join("big.bin");
    std::fs::write(&f, vec![7u8; 80_000_000]).unwrap();
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("b")).await;
    let paused = Arc::new(AtomicBool::new(false));
    let port = gated_proxy(bob.snapshot().local.tcp_port, paused.clone(), 20_000_000).await;
    let peer = connect(&alice, port);
    let id = send(&alice, &peer, &f);
    offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    wait_for(&bob, "some", 20, |s| {
        (s.transfers[0].bytes_transferred > 15_000_000).then_some(())
    })
    .await;
    paused.store(true, SeqCst);
    let show = |l: &str| {
        for (n, e) in [("sender  ", &alice), ("receiver", &bob)] {
            let t = e.snapshot().transfers[0].clone();
            println!(
                "{l} {n} bytes={} speed_bps={:.0} -> window shows {:.0} s left",
                t.bytes_transferred,
                t.speed_bps,
                (t.total_bytes - t.bytes_transferred) as f64 / t.speed_bps
            );
        }
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    show("stalled 1 s ");
    let x = alice.snapshot().transfers[0].clone();
    tokio::time::sleep(Duration::from_secs(14)).await;
    show("stalled 15 s");
    let y = alice.snapshot().transfers[0].clone();
    assert_eq!(x.bytes_transferred, y.bytes_transferred);
    alice.cancel_transfer(&id).unwrap();
    assert!(
        y.speed_bps < x.speed_bps / 2.0,
        "speed must fall while nothing moves"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_settings_at_once() {
    let root = TestDir::new("settings");
    let path = root.join("settings.json");
    let mut o = opts("Start", &root.join("dl"));
    o.settings_path = Some(path.clone());
    let e = Arc::new(Engine::start(o, Box::new(|_| {})).await.unwrap());
    let (mut lost, mut broken, mut sample) = (0, 0, String::new());
    for i in 0..500 {
        let b = Arc::new(Barrier::new(2));
        let (e1, b1) = (e.clone(), b.clone());
        let (e2, b2) = (e.clone(), b.clone());
        let name = if i % 2 == 0 {
            format!("Name {i} long enough to differ")
        } else {
            format!("N{i}")
        };
        let a = std::thread::spawn(move || {
            b1.wait();
            e1.update_name(&name).unwrap();
        });
        let c = std::thread::spawn(move || {
            b2.wait();
            e2.set_check_updates(i % 2 == 0).unwrap();
        });
        a.join().unwrap();
        c.join().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let live = e.snapshot().local;
        match serde_json::from_str::<Settings>(&text) {
            Err(err) => {
                broken += 1;
                sample = format!("{err}: {text:?}");
            }
            Ok(s) if s.device_name != live.name || s.check_updates != live.check_updates => {
                lost += 1
            }
            _ => {}
        }
    }
    println!("500 rounds: a change lost on disk {lost} times, file left as invalid JSON {broken} times {sample}");
    assert_eq!((lost, broken), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_ending_in_space() {
    let root = TestDir::new("space");
    let e = start("Bob", &root.join("x")).await;
    let picked = root.join("Client files ");
    std::fs::create_dir_all(&picked).unwrap();
    let s = e.set_download_dir(&picked.to_string_lossy()).unwrap();
    println!(
        "picked {:?}\nsaved  {:?}\nfolders now: {:?}",
        picked,
        s.local.download_dir,
        std::fs::read_dir(&root.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>()
    );
    assert_eq!(PathBuf::from(s.local.download_dir), picked);
}

// ---------------- races and load that should hold ----------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_withdraw_race() {
    let root = TestDir::new("race");
    let f = root.join("a.txt");
    std::fs::write(&f, vec![1u8; 200_000]).unwrap();
    let alice = Arc::new(start("Alice", &root.join("a")).await);
    let bob = Arc::new(start("Bob", &root.join("b")).await);
    let peer = connect(&alice, bob.snapshot().local.tcp_port);
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for i in 0..200u64 {
        let id = send(&alice, &peer, &f);
        offer(&bob, &id).await;
        let (a, i1) = (alice.clone(), id.clone());
        let (b, i2) = (bob.clone(), id.clone());
        let d = Duration::from_micros(i * 13 % 1500);
        let h1 = std::thread::spawn(move || {
            std::thread::sleep(d);
            let _ = a.cancel_transfer(&i1);
        });
        let h2 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_micros(700));
            b.respond_offer(&i2, i % 5 != 0).is_ok()
        });
        h1.join().unwrap();
        let ok = h2.join().unwrap();
        let x = done(&alice, &id).await;
        let end = Instant::now() + Duration::from_secs(10);
        let y = loop {
            let s = bob.snapshot();
            let t = s.transfers.iter().find(|t| t.id == id).cloned();
            if s.offers.is_empty() && t.as_ref().map_or(true, |t| t.finished_at.is_some()) {
                break t;
            }
            assert!(Instant::now() < end, "stuck: {s:#?}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        };
        *seen
            .entry(format!(
                "alice={} bob={} answer_ok={ok}",
                x.status,
                y.map_or("none".into(), |t| t.status)
            ))
            .or_default() += 1;
        let _ = (alice.clear_finished(), bob.clear_finished());
    }
    println!("{seen:#?}");
}

/// Something accepts the connection but never answers: what does Alice's window say meanwhile?
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_while_connecting() {
    let root = TestDir::new("connecting");
    let f = root.join("a.txt");
    std::fs::write(&f, b"hello").unwrap();
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let alice = start("Alice", &root.join("a")).await;
    let peer = connect(&alice, silent.local_addr().unwrap().port());
    let id = send(&alice, &peer, &f);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let t = alice.snapshot().transfers[0].clone();
    println!(
        "5 s in, scan finished (files_count={} total_bytes={}), status={:?}",
        t.files_count, t.total_bytes, t.status
    );
    let t0 = Instant::now();
    let d = done(&alice, &id).await;
    println!("ended {:?} later: {:?}", t0.elapsed(), d.error);
}

/// Bob's download folder can't be used. What does Alice read?
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whose_folder() {
    let root = TestDir::new("whose");
    let f = root.join("a.txt");
    std::fs::write(&f, b"hello").unwrap();
    std::fs::write(root.join("notafolder"), b"").unwrap();
    let alice = start("Alice", &root.join("a")).await;
    let bob = start("Bob", &root.join("notafolder")).await;
    let peer = connect(&alice, bob.snapshot().local.tcp_port);
    let id = send(&alice, &peer, &f);
    offer(&bob, &id).await;
    bob.respond_offer(&id, true).unwrap();
    println!(
        "sender's window: Sending to Bob failed / {}",
        done(&alice, &id).await.error.unwrap()
    );
}
