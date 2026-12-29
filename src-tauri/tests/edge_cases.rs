//! 100 edge cases. The first 66 are single questions about validation and
//! settings; the other 34 run real engines against odd files, a full or
//! tampered disk, a hostile sender that speaks the real protocol, and
//! commands that arrive at the wrong moment.

mod lab;

use beamdrop_lib::config::Settings;
use beamdrop_lib::crypto::{SecureChannel, StaticKey};
use beamdrop_lib::discovery::{build_packet, parse_packet};
use beamdrop_lib::protocol::*;
use lab::*;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

type Outcome = Result<String, String>;
type Case = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Outcome> + Send>> + Send + Sync>;

fn check(ok: bool, message: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(message()) }
}

fn simple(ok: bool, message: String) -> Case {
    let outcome = if ok { Ok("as intended".to_string()) } else { Err(message) };
    Arc::new(move || {
        let outcome = outcome.clone();
        Box::pin(async move { outcome })
    })
}

fn engine<F>(case: fn() -> F) -> Case
where
    F: Future<Output = Result<(), String>> + Send + 'static,
{
    Arc::new(move || {
        let run = case();
        Box::pin(async move { run.await.map(|()| "as intended".to_string()) })
    })
}

// ---------------------------------------------------------------------------
// 66 questions without a network
// ---------------------------------------------------------------------------

fn questions() -> Vec<(String, Case)> {
    let mut cases: Vec<(String, Case)> = Vec::new();
    let long = "x".repeat(256);
    let deep = "a/".repeat(600);
    // 20 paths that must never be accepted from the network.
    for path in [
        "", "/", "/etc/passwd", "..", "../x", "a/../b", "a/..", "./a", "a/./b", "a//b", "a/", "a\\b",
        "C:/x", "a:stream", "NUL", "com1.txt", "end.", "end ", long.as_str(), deep.as_str(),
    ] {
        let shown: String = path.chars().take(16).collect();
        cases.push((format!("path refused {shown:?}"), simple(validate_rel_path(path).is_err(), "accepted".into())));
    }
    // 10 unusual paths that are fine.
    for path in [
        "a", ".hidden", "...a", "a b/c d.txt", "报告/最终.docx", "ملف.pdf", "🎉.png", "com10.txt", "nulls.txt",
        "x/y/z/'quoted' & (1) [2] {3} #4 50%.txt",
    ] {
        let result = validate_rel_path(path);
        cases.push((format!("path accepted {path:?}"), simple(result.is_ok(), format!("{result:?}"))));
    }
    // 10 direct addresses.
    for (text, good) in [
        ("192.168.1.42:47421", true), ("  10.0.0.2:1  ", true), ("172.16.0.9:65535", true),
        ("192.168.1.42", false), ("192.168.1.42:0", false), ("192.168.1.42:65536", false),
        ("0.0.0.0:47421", false), ("255.255.255.255:47421", false), ("224.0.0.1:47421", false), ("laptop:47421", false),
    ] {
        cases.push((format!("address {text:?}"), simple(parse_direct_address(text).is_ok() == good, format!("expected {good}"))));
    }
    // 10 announcements.
    let id = "11111111-2222-4333-8444-555555555555";
    let packet = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut value = serde_json::from_slice(&build_packet(id, "Laptop", 1234, &[1; 32], "linux")).unwrap();
        change(&mut value);
        parse_packet(&serde_json::to_vec(&value).unwrap())
    };
    let bad: [(&str, &dyn Fn(&mut serde_json::Value)); 6] = [
        ("wrong magic", &|v| v["magic"] = "x".into()),
        ("other version", &|v| v["v"] = 9.into()),
        ("reserved id", &|v| v["id"] = "manual:1.2.3.4:5".into()),
        ("port zero", &|v| v["port"] = 0.into()),
        ("short key", &|v| v["public_key"] = "AAAA".into()),
        ("missing name", &|v| { v.as_object_mut().unwrap().remove("name"); }),
    ];
    for (name, change) in bad {
        cases.push((format!("announcement refused, {name}"), simple(packet(change).is_none(), "accepted".into())));
    }
    let unknown = packet(&|v| v["platform"] = "toaster".into()).map(|a| a.platform);
    cases.push(("announcement, unknown platform".into(), simple(unknown.as_deref() == Some("unknown"), format!("{unknown:?}"))));
    let long_name = packet(&|v| v["name"] = "n".repeat(300).into()).map(|a| a.name.chars().count());
    cases.push(("announcement, long name is shortened".into(), simple(long_name == Some(32), format!("{long_name:?}"))));
    let blank = packet(&|v| v["name"] = " \n\t ".into()).map(|a| a.name);
    cases.push(("announcement, blank name gets a word".into(), simple(blank.is_some_and(|n| !n.trim().is_empty()), "blank".into())));
    let bidi = packet(&|v| v["name"] = "abc\u{202E}gpj.exe\u{200B}".into()).map(|a| a.name).unwrap_or_default();
    cases.push(("announcement, direction override removed".into(), simple(!bidi.contains(['\u{202E}', '\u{200B}']), format!("{bidi:?}"))));
    // 6 settings files.
    for (name, text, keeps_name) in [
        ("empty", "", false),
        ("cut off", "{\"device_name\":\"Stud", false),
        ("wrong type", "{\"device_name\":5}", false),
        ("extra field", "{\"device_name\":\"Studio\",\"later\":1}", true),
        ("blank name", "{\"device_name\":\"  \"}", false),
        ("relative folder", "{\"device_name\":\"Studio\",\"download_dir\":\"in\"}", true),
    ] {
        let root = TestDir::new("settings");
        write(&root.join("settings.json"), text.as_bytes());
        let loaded = Settings::load(&root.join("settings.json"));
        let ok = loaded.download_dir.is_absolute() && !loaded.device_name.trim().is_empty() && (loaded.device_name == "Studio") == keeps_name;
        cases.push((format!("settings, {name}"), simple(ok, format!("{loaded:?}"))));
    }
    // 10 names made by BeamDrop itself.
    for (name, is_dir, wanted) in [
        ("a.txt", false, "a (2).txt"), ("a", false, "a (2)"), (".bashrc", false, ".bashrc (2)"),
        ("v1.2", true, "v1.2 (2)"), ("a.tar.gz", false, "a.tar (2).gz"),
    ] {
        let made = numbered_name(name, is_dir, 2);
        cases.push((format!("numbered {name:?}"), simple(made == wanted, made.clone())));
    }
    for raw in ["..", "a/b", "CON", " . ", "\u{7}bell"] {
        let made = sanitize_folder_component(raw);
        cases.push((format!("sender folder {raw:?}"), simple(validate_rel_path(&made).is_ok(), made.clone())));
    }
    cases
}

// ---------------------------------------------------------------------------
// 34 situations with real engines
// ---------------------------------------------------------------------------

struct Pair {
    root: TestDir,
    alice: Node,
    bob: Node,
}

async fn pair() -> Pair {
    let root = TestDir::new("edge");
    let alice = Node::start("Alice", root.join("alice in")).await;
    let bob = Node::start("Bob", root.join("bob in")).await;
    Pair { root, alice, bob }
}

impl Pair {
    fn out(&self, name: &str) -> std::path::PathBuf {
        self.root.join("out").join(name)
    }
    /// Send, accept, and wait. Returns both views and what is on Bob's disk.
    async fn send(&self, names: &[&str]) -> Result<(String, String, Vec<String>, usize), String> {
        let paths: Vec<_> = names.iter().map(|name| self.out(name)).collect();
        let id = self.alice.send(self.bob.port(), &paths);
        self.bob.offer(&id).await?;
        self.bob.engine.respond_offer(&id, true)?;
        let (sent, received) = (self.alice.end(&id).await?, self.bob.end(&id).await?);
        Ok((sent.status, received.status, on_disk(&self.bob.downloads), received.skipped_count.max(sent.skipped_count)))
    }
    async fn expect(&self, names: &[&str], wanted: &[&str], skipped: usize) -> Result<(), String> {
        let (sent, received, files, left_out) = self.send(names).await?;
        check(sent == "completed" && received == "completed", || format!("{sent} / {received}"))?;
        let wanted: Vec<String> = wanted.iter().map(|w| format!("Alice/{w}")).collect();
        check(files == wanted, || format!("on disk: {files:?}, wanted {wanted:?}"))?;
        check(left_out == skipped, || format!("{left_out} left out, wanted {skipped}"))
    }
}

/// Files and empty folders.
fn on_disk(folder: &Path) -> Vec<String> {
    let all = tree(folder);
    all.keys()
        .filter(|path| !path.ends_with('/') || !all.keys().any(|other| other != *path && other.starts_with(*path)))
        .cloned()
        .collect()
}

/// A sender that speaks the protocol but follows its own rules.
struct Raw(SecureChannel);

impl Raw {
    async fn hello(port: u16, version: u16) -> Raw {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let key = StaticKey::generate().unwrap();
        let mut raw = Raw(SecureChannel::initiator(stream, &key, None, Duration::from_secs(5)).await.unwrap());
        let hello = serde_json::json!({"version": version, "name": "Raw", "platform": "linux"});
        raw.frame(FRAME_SERVER_HELLO, hello.to_string().as_bytes()).await;
        raw.next().await; // the receiver's hello
        raw
    }
    async fn frame(&mut self, kind: u8, payload: &[u8]) {
        // The receiver may hang up at any point, which the cases check for.
        let _ = self.0.send(&[&[kind], payload].concat()).await;
    }
    async fn next(&mut self) -> Option<(u8, Vec<u8>)> {
        let frame = tokio::time::timeout(Duration::from_secs(10), self.0.recv()).await.ok()?.ok()?;
        Some((frame[0], frame[1..].to_vec()))
    }
    async fn offer(&mut self, id: &str, files: &[(&str, u64, Option<u64>)]) {
        let files: Vec<_> = files
            .iter()
            .map(|(path, size, modified)| FileEntry { path: path.to_string(), size: *size, modified: *modified })
            .collect();
        let offer = Offer {
            version: PROTOCOL_VERSION,
            transfer_id: id.into(),
            sender_name: "Raw".into(),
            total_bytes: files.iter().map(|f| f.size).sum(),
            files,
            dirs: Vec::new(),
            skipped: Vec::new(),
            skipped_count: 0,
        };
        let bytes = serde_json::to_vec(&offer).unwrap();
        for (index, chunk) in bytes.chunks(OFFER_CHUNK_SIZE).enumerate() {
            let last = (index + 1) * OFFER_CHUNK_SIZE >= bytes.len();
            self.frame(FRAME_OFFER_CHUNK, &[&[last as u8], chunk].concat()).await;
        }
    }
    async fn file(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(DATA_CHUNK_SIZE) {
            self.frame(FRAME_DATA, chunk).await;
        }
        self.frame(FRAME_FILE_END, blake3::hash(bytes).as_bytes()).await;
    }
}

const RAW_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

/// Offer `files`, get accepted, send whatever `script` sends, and return the
/// receiver's status together with its disk.
async fn raw_transfer<F>(files: &[(&str, u64, Option<u64>)], script: impl FnOnce(Raw) -> F) -> Result<(String, Vec<String>), String>
where
    F: Future<Output = Raw>,
{
    let root = TestDir::new("raw");
    let bob = Node::start("Bob", root.join("in")).await;
    let mut raw = Raw::hello(bob.port(), PROTOCOL_VERSION).await;
    raw.offer(RAW_ID, files).await;
    bob.offer(RAW_ID).await?;
    bob.engine.respond_offer(RAW_ID, true)?;
    let answer = raw.next().await;
    check(matches!(answer, Some((FRAME_DECISION, _))), || format!("no answer to the offer: {answer:?}"))?;
    let _open = script(raw).await;
    let end = bob.end(RAW_ID).await?;
    bob.problems()?;
    let disk = on_disk(&bob.downloads);
    check(!disk.iter().any(|path| path.contains(".beamdrop-")), || format!("left behind: {disk:?}"))?;
    Ok((end.status, disk))
}

async fn raw_must_fail<F>(files: &[(&str, u64, Option<u64>)], script: impl FnOnce(Raw) -> F) -> Result<(), String>
where
    F: Future<Output = Raw>,
{
    let (status, disk) = raw_transfer(files, script).await?;
    check(status == "failed" && disk.is_empty(), || format!("{status}, on disk: {disk:?}"))
}

/// The receiver must refuse the offer without showing it to anyone.
async fn raw_offer_refused(files: &[(&str, u64, Option<u64>)]) -> Result<(), String> {
    let root = TestDir::new("raw");
    let bob = Node::start("Bob", root.join("in")).await;
    let mut raw = Raw::hello(bob.port(), PROTOCOL_VERSION).await;
    raw.offer(RAW_ID, files).await;
    let answer = raw.next().await;
    check(matches!(answer, Some((FRAME_ERROR, _))), || format!("answered {answer:?}"))?;
    check(bob.engine.snapshot().offers.is_empty(), || "the offer was shown".into())
}

fn situations() -> Vec<(String, Case)> {
    let mut cases: Vec<(String, Case)> = Vec::new();
    let mut add = |name: &str, case: Case| cases.push((name.to_string(), case));

    add("only an empty file", engine(|| async {
        let p = pair().await;
        write(&p.out("zero"), b"");
        p.expect(&["zero"], &["zero"], 0).await
    }));
    add("only an empty folder", engine(|| async {
        let p = pair().await;
        std::fs::create_dir_all(p.out("Nothing")).unwrap();
        p.expect(&["Nothing"], &["Nothing/"], 0).await
    }));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{symlink, PermissionsExt};
        add("a file without read permission", engine(|| async {
            let p = pair().await;
            write(&p.out("D/ok"), b"1");
            write(&p.out("D/secret"), b"2");
            std::fs::set_permissions(p.out("D/secret"), std::fs::Permissions::from_mode(0)).unwrap();
            p.expect(&["D"], &["D/ok"], 1).await
        }));
        add("a folder without read permission", engine(|| async {
            let p = pair().await;
            write(&p.out("D/ok"), b"1");
            write(&p.out("D/shut/x"), b"2");
            std::fs::set_permissions(p.out("D/shut"), std::fs::Permissions::from_mode(0)).unwrap();
            let result = p.expect(&["D"], &["D/ok", "D/shut/"], 1).await;
            std::fs::set_permissions(p.out("D/shut"), std::fs::Permissions::from_mode(0o700)).unwrap();
            result
        }));
        add("links inside a folder are not followed", engine(|| async {
            let p = pair().await;
            write(&p.root.join("private/key"), b"secret");
            write(&p.out("D/ok"), b"1");
            symlink(p.root.join("private/key"), p.out("D/link")).unwrap();
            symlink(p.root.join("private"), p.out("D/linkdir")).unwrap();
            symlink(p.out("D"), p.out("D/loop")).unwrap();
            let (sent, received, files, _) = p.send(&["D"]).await?;
            check(sent == "completed" && received == "completed" && files == ["Alice/D/ok"], || format!("{files:?}"))
        }));
        add("a selected link sends the file it points to", engine(|| async {
            let p = pair().await;
            write(&p.root.join("real"), b"1");
            std::fs::create_dir_all(p.root.join("out")).unwrap();
            symlink(p.root.join("real"), p.out("shortcut")).unwrap();
            p.expect(&["shortcut"], &["shortcut"], 0).await
        }));
        add("a named pipe never blocks", engine(|| async {
            let p = pair().await;
            write(&p.out("D/ok"), b"1");
            let made = std::process::Command::new("mkfifo").arg(p.out("D/pipe")).status().unwrap();
            check(made.success(), || "mkfifo failed".into())?;
            let (sent, _, files, _) = p.send(&["D"]).await?;
            check(sent == "completed" && files == ["Alice/D/ok"], || format!("{sent} {files:?}"))
        }));
        add("names Windows can't store are listed", engine(|| async {
            let p = pair().await;
            for name in ["ok", "a:b", "what?", "dot.", "NUL"] {
                write(&p.out("D").join(name), b"1");
            }
            p.expect(&["D"], &["D/ok"], 4).await
        }));
        add("names that differ only in capitals", engine(|| async {
            let p = pair().await;
            write(&p.out("D/Read.txt"), b"1");
            write(&p.out("D/read.txt"), b"2");
            let (sent, _, files, skipped) = p.send(&["D"]).await?;
            check(sent == "completed" && files.len() == 1 && skipped == 1, || format!("{sent} {files:?} {skipped}"))
        }));
        add("a name that isn't text", engine(|| async {
            let p = pair().await;
            write(&p.out("D/ok"), b"1");
            write(&p.out("D").join(std::ffi::OsStr::from_bytes(b"bad\xFF")), b"2");
            p.expect(&["D"], &["D/ok"], 1).await
        }));
        add("the sender's folder is a link to somewhere else", engine(|| async {
            let p = pair().await;
            write(&p.root.join("elsewhere/mine"), b"mine");
            std::fs::create_dir_all(&p.bob.downloads).unwrap();
            symlink(p.root.join("elsewhere"), p.bob.downloads.join("Alice")).unwrap();
            write(&p.out("D/ok"), b"1");
            let id = p.alice.send(p.bob.port(), &[p.out("D")]);
            p.bob.offer(&id).await?;
            p.bob.engine.respond_offer(&id, true)?;
            p.alice.end(&id).await?;
            p.bob.end(&id).await?;
            check(std::fs::read(p.root.join("elsewhere/mine")).unwrap() == b"mine", || "a file was touched".into())
        }));
        add("a download folder that can't be written", engine(|| async {
            let p = pair().await;
            std::fs::create_dir_all(&p.bob.downloads).unwrap();
            std::fs::set_permissions(&p.bob.downloads, std::fs::Permissions::from_mode(0o500)).unwrap();
            write(&p.out("ok"), b"1");
            let (sent, received, files, _) = p.send(&["ok"]).await?;
            std::fs::set_permissions(&p.bob.downloads, std::fs::Permissions::from_mode(0o700)).unwrap();
            check(sent == "failed" && received == "failed" && files.is_empty(), || format!("{sent} / {received}"))
        }));
    }
    add("the same item picked twice", engine(|| async {
        let p = pair().await;
        write(&p.out("one"), b"1");
        p.expect(&["one", "one"], &["one"], 0).await
    }));
    add("a folder and a file inside it both picked", engine(|| async {
        let p = pair().await;
        write(&p.out("D/in"), b"1");
        p.expect(&["D", "D/in"], &["D/in", "in"], 0).await
    }));
    add("a file is in the way of the sender's folder", engine(|| async {
        let p = pair().await;
        write(&p.bob.downloads.join("Alice"), b"mine");
        write(&p.out("ok"), b"1");
        let (sent, received, _, _) = p.send(&["ok"]).await?;
        check(sent == received, || format!("{sent} / {received}"))?;
        check(std::fs::read(p.bob.downloads.join("Alice")).unwrap() == b"mine", || "it was replaced".into())
    }));
    add("two laptops with the same name", engine(|| async {
        let p = pair().await;
        let twin = Node::start("Alice", p.root.join("twin in")).await;
        write(&p.out("1/same"), b"first");
        write(&p.out("2/same"), b"second");
        let one = p.alice.send(p.bob.port(), &[p.out("1/same")]);
        let two = twin.send(p.bob.port(), &[p.out("2/same")]);
        for id in [&one, &two] {
            p.bob.offer(id).await?;
            p.bob.engine.respond_offer(id, true)?;
        }
        for id in [&one, &two] {
            p.bob.end(id).await?;
        }
        let files = on_disk(&p.bob.downloads);
        check(files == ["Alice/same", "Alice/same (2)"], || format!("{files:?}"))
    }));
    add("a 255-character Chinese file name", engine(|| async {
        let name = format!("{}.txt", "报".repeat(251));
        let (status, disk) = raw_transfer(&[(&name, 2, None), ("ok", 1, None)], |mut raw| async move {
            raw.file(b"hi").await;
            raw.file(b"1").await;
            raw.frame(FRAME_COMPLETE, &[]).await;
            raw
        }).await?;
        check(status == "completed" && disk.len() == 2, || format!("{status}, on disk: {}", disk.len()))?;
        check(disk.iter().any(|path| path.ends_with(".txt")), || "the ending was lost".into())
    }));
    add("a modified time in the far future", engine(|| async {
        let (status, disk) = raw_transfer(&[("x", 1, Some(u64::MAX))], |mut raw| async move {
            raw.file(b"1").await;
            raw.frame(FRAME_COMPLETE, &[]).await;
            raw
        }).await?;
        check(status == "completed" && disk.len() == 1, || format!("{status} {disk:?}"))
    }));
    add("more data than announced", engine(|| raw_must_fail(&[("x", 1, None)], |mut raw| async move {
        raw.file(b"12").await;
        raw
    })));
    add("less data than announced", engine(|| raw_must_fail(&[("x", 5, None)], |mut raw| async move {
        raw.file(b"12").await;
        raw
    })));
    add("a wrong checksum", engine(|| raw_must_fail(&[("x", 2, None)], |mut raw| async move {
        raw.frame(FRAME_DATA, b"12").await;
        raw.frame(FRAME_FILE_END, &[0; 32]).await;
        raw
    })));
    add("finished before every file", engine(|| raw_must_fail(&[("x", 2, None)], |mut raw| async move {
        raw.frame(FRAME_COMPLETE, &[]).await;
        raw
    })));
    add("an unknown message type", engine(|| raw_must_fail(&[("x", 2, None)], |mut raw| async move {
        raw.frame(0x77, b"?").await;
        raw
    })));
    add("an offer with a path outside the folder", engine(|| raw_offer_refused(&[("../../x", 1, None)])));
    add("an offer with the same file twice", engine(|| raw_offer_refused(&[("x", 1, None), ("X", 1, None)])));
    add("an offer whose size overflows", engine(|| raw_offer_refused(&[("x", MAX_TOTAL_BYTES + 1, None)])));
    add("another protocol version", engine(|| async {
        let root = TestDir::new("raw");
        let bob = Node::start("Bob", root.join("in")).await;
        let mut raw = Raw::hello(bob.port(), 1).await;
        let answer = raw.next().await;
        check(matches!(answer, Some((FRAME_ERROR, _))), || format!("answered {answer:?}"))
    }));
    add("noise on the transfer port", engine(|| async {
        let p = pair().await;
        for _ in 0..20 {
            use tokio::io::AsyncWriteExt;
            let mut stream = TcpStream::connect(("127.0.0.1", p.bob.port())).await.unwrap();
            let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        }
        write(&p.out("ok"), b"1");
        p.expect(&["ok"], &["ok"], 0).await
    }));
    add("the seventeenth waiting offer", engine(|| async {
        let p = pair().await;
        write(&p.out("ok"), b"1");
        let ids: Vec<_> = (0..16).map(|_| p.alice.send(p.bob.port(), &[p.out("ok")])).collect();
        for id in &ids {
            p.bob.offer(id).await?;
        }
        let extra = p.alice.send(p.bob.port(), &[p.out("ok")]);
        let end = p.alice.end(&extra).await?;
        check(end.status == "failed" && p.bob.engine.snapshot().offers.len() == 16, || end.status.clone())
    }));
    add("leftovers of a crash are removed, similar folders are not", engine(|| async {
        let root = TestDir::new("crash");
        let sender = root.join("in").join("Alice");
        let leftover = format!(".beamdrop-{}", uuid::Uuid::new_v4().simple());
        write(&sender.join(&leftover).join("0.part"), b"half a file");
        let yesterday = std::time::SystemTime::now() - Duration::from_secs(86_400);
        std::fs::File::open(sender.join(&leftover)).unwrap().set_modified(yesterday).unwrap();
        write(&sender.join(".beamdrop-notes").join("mine"), b"mine");
        write(&sender.join("kept"), b"kept");
        let bob = Node::start("Bob", root.join("in")).await;
        bob.until("the leftovers to go", |_| (!sender.join(&leftover).exists()).then_some(())).await?;
        let files = on_disk(&sender);
        check(files == [".beamdrop-notes/mine", "kept"], || format!("{files:?}"))
    }));
    add("cancelling on a link that barely moves", engine(|| async {
        let p = pair().await;
        for index in 0..8 {
            write(&p.out("D").join(format!("{index}")), &content(index, 1_500_000));
        }
        let network = proxy(p.bob.port(), Link { rate: 900_000, ..Default::default() }).await;
        let id = p.alice.send(network.port, &[p.out("D")]);
        p.bob.offer(&id).await?;
        p.bob.engine.respond_offer(&id, true)?;
        network.reached(2_000_000).await;
        p.alice.engine.cancel_transfer(&id)?;
        let (sent, received) = (p.alice.end(&id).await?, p.bob.end(&id).await?);
        check(sent.status == received.status, || format!("{} / {}", sent.status, received.status))?;
        check(on_disk(&p.bob.downloads).is_empty(), || "files were kept".into())
    }));
    add("answering an offer twice", engine(|| async {
        let p = pair().await;
        write(&p.out("ok"), b"1");
        let id = p.alice.send(p.bob.port(), &[p.out("ok")]);
        p.bob.offer(&id).await?;
        p.bob.engine.respond_offer(&id, true)?;
        check(p.bob.engine.respond_offer(&id, false).is_err(), || "the second answer counted".into())?;
        check(p.bob.end(&id).await?.status == "completed", || "it didn't complete".into())
    }));
    add("a second key for a laptop that is still here", engine(|| async {
        let (packets, bob, _root) = discovering_node().await;
        let id = uuid::Uuid::new_v4().to_string();
        packets.announce(&id, "Alice", 4000, [1; 32]).await;
        bob.until("Alice", |s| s.peers.iter().any(|p| p.id == id).then_some(())).await?;
        packets.announce(&id, "Mallory", 6666, [2; 32]).await;
        packets.announce(&uuid::Uuid::new_v4().to_string(), "Later", 4001, [3; 32]).await;
        bob.until("the later laptop", |s| s.peers.iter().any(|p| p.name == "Later").then_some(())).await?;
        let peers = bob.engine.snapshot().peers;
        let alice = peers.iter().find(|p| p.id == id).ok_or("Alice is gone")?;
        check(alice.name == "Alice" && alice.port == 4000, || format!("now {} on port {}", alice.name, alice.port))
    }));
    add("thousands of made-up laptops", engine(|| async {
        let (packets, bob, _root) = discovering_node().await;
        for index in 0..3_000u32 {
            packets.announce(&uuid::Uuid::new_v4().to_string(), &format!("Fake {index}"), 4000, [7; 32]).await;
        }
        let settled = Instant::now() + Duration::from_secs(1);
        while Instant::now() < settled {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let shown = bob.engine.snapshot().peers.len();
        check(shown > 0 && shown <= 256, || format!("{shown} laptops in the list"))
    }));
    cases
}

struct Announcer {
    socket: tokio::net::UdpSocket,
    target: u16,
}

impl Announcer {
    async fn announce(&self, id: &str, name: &str, port: u16, key: [u8; 32]) {
        let packet = build_packet(id, name, port, &key, "linux");
        self.socket.send_to(&packet, ("127.0.0.1", self.target)).await.unwrap();
        // Keeps the kernel's receive queue from overflowing.
        tokio::task::yield_now().await;
    }
}

async fn discovering_node() -> (Announcer, Node, TestDir) {
    let root = TestDir::new("discovery");
    let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let bob = Node::start_with("Bob", root.join("in"), |options| options.discovery_port = free).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    (Announcer { socket, target: free }, bob, root)
}

#[tokio::test(flavor = "multi_thread")]
async fn edge_cases() {
    let mut cases = questions();
    assert_eq!(cases.len(), 66);
    cases.extend(situations());
    let names = cases.iter().enumerate().map(|(index, (name, _))| format!("edge-{index:03} {name}")).collect();
    // 10 situations need links, pipes or names that only Unix allows.
    let expected = if cfg!(unix) { 100 } else { 100 - 10 };
    run_all("edge_cases", expected, names, move |index| (cases[index].1)()).await;
}
