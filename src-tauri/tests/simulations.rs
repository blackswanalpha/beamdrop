//! 1,000 seeded simulations. Each builds random files, a random network and a
//! random situation, runs real engines against each other, and then compares
//! both screens with the bytes on disk. Rerun one with
//! `BEAMDROP_LAB_ONLY=seed-0123`.

mod lab;

use lab::*;
use std::path::PathBuf;

const RUNS: usize = 1_000;

/// What happens to the transfer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Situation {
    Smooth,
    Declined,
    SenderCancelsWhileWaiting,
    LinkCutWhileWaiting,
    SenderCancels,
    ReceiverCancels,
    LinkCut,
    BitFlipped,
    SourceShrinks,
    SourceGrows,
    SourceDeleted,
    SeveralAtOnce,
    BothWays,
    SentAgainAfterCut,
}

const SITUATIONS: [(Situation, u64); 14] = [
    (Situation::Smooth, 20),
    (Situation::Declined, 5),
    (Situation::SenderCancelsWhileWaiting, 5),
    (Situation::LinkCutWhileWaiting, 4),
    (Situation::SenderCancels, 12),
    (Situation::ReceiverCancels, 12),
    (Situation::LinkCut, 12),
    (Situation::BitFlipped, 6),
    (Situation::SourceShrinks, 4),
    (Situation::SourceGrows, 4),
    (Situation::SourceDeleted, 4),
    (Situation::SeveralAtOnce, 5),
    (Situation::BothWays, 3),
    (Situation::SentAgainAfterCut, 4),
];

fn situation(rng: &mut Rng) -> Situation {
    let mut roll = rng.below(SITUATIONS.iter().map(|(_, weight)| weight).sum());
    for (situation, weight) in SITUATIONS {
        if roll < weight {
            return situation;
        }
        roll -= weight;
    }
    unreachable!()
}

const WORDS: [&str; 16] = [
    "Invoice", "photo", "Ünïcode", "报告", "отчёт", "a", ".hidden", "with space", "semi;colon",
    "emoji 🎉", "tar.gz", "UPPER", "o'brien", "100%", "#tag", "ملف",
];

/// A selection: some folders and loose files, with everything they contain.
struct Selection {
    paths: Vec<PathBuf>,
    files: Vec<(String, PathBuf, usize)>,
    bytes: u64,
}

fn make_selection(rng: &mut Rng, base: &std::path::Path, tag: &str) -> Selection {
    let mut selection = Selection { paths: Vec::new(), files: Vec::new(), bytes: 0 };
    let roots = rng.range(1, 3);
    let budget = *rng.pick(&[40_000u64, 300_000, 1_500_000]);
    for root in 0..roots {
        let name = format!("{} {tag}{root}", rng.pick(&WORDS));
        let folder = rng.chance(65);
        let count = if folder { rng.range(0, 14) } else { 1 };
        let top = base.join(&name);
        if folder {
            std::fs::create_dir_all(&top).unwrap();
            if rng.chance(30) {
                std::fs::create_dir_all(top.join("empty").join("inside")).unwrap();
            }
        }
        for index in 0..count {
            let size = match rng.below(10) {
                0 => 0,
                1 => 59_000,
                2 => rng.range(1, budget),
                _ => rng.range(1, 9_000),
            } as usize;
            let rel = if folder {
                let mut rel = name.clone();
                for _ in 0..rng.below(4) {
                    rel += &format!("/{}", rng.pick(&WORDS));
                }
                format!("{rel}/{index} {}.dat", rng.pick(&WORDS))
            } else {
                name.clone()
            };
            let path = base.join(&rel);
            write(&path, &content(rng.next(), size));
            selection.bytes += size as u64;
            selection.files.push((rel, path, size));
        }
        selection.paths.push(top);
    }
    selection
}

fn expected(selection: &Selection) -> Vec<(String, String)> {
    let mut list: Vec<_> = selection
        .files
        .iter()
        .map(|(rel, path, _)| (rel.clone(), hash(&std::fs::read(path).unwrap_or_default())))
        .collect();
    list.sort();
    list
}

fn random_link(rng: &mut Rng) -> Link {
    Link {
        delay_ms: *rng.pick(&[0, 0, 0, 1, 5, 20]),
        rate: *rng.pick(&[0, 0, 0, 20_000_000, 6_000_000]),
        piece: *rng.pick(&[0, 0, 0, 1, 7, 1_000, 60_000]),
        ..Default::default()
    }
}

fn check(ok: bool, message: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(message()) }
}

/// Everything that must hold on the receiver's disk, whatever happened.
fn check_disk(
    downloads: &std::path::Path,
    before: &std::collections::BTreeMap<String, String>,
    arrived: impl FnOnce(&[(String, String)]) -> Result<(), String>,
) -> Result<(), String> {
    let after = tree(downloads);
    for (path, hash) in before {
        check(after.get(path) == Some(hash), || format!("an older file was changed or removed: {path}"))?;
    }
    if let Some(left) = after.keys().find(|path| path.contains(".beamdrop-") || path.ends_with(".part")) {
        return Err(format!("a temporary item was left behind: {left}"));
    }
    let new: std::collections::BTreeMap<String, String> = after
        .into_iter()
        .filter(|(path, _)| !before.contains_key(path))
        // Drop the sender's folder from the front.
        .filter_map(|(path, hash)| path.split_once('/').map(|(_, rest)| (rest.to_string(), hash)))
        .filter(|(path, _)| !path.is_empty())
        .collect();
    arrived(&files_of(&new))
}

/// Something from an earlier transfer that is already in the sender's folder,
/// sometimes under exactly the names that are about to arrive.
fn older_files(rng: &mut Rng, downloads: &std::path::Path, sender: &str, selection: &Selection) {
    if rng.chance(50) {
        write(&downloads.join(sender).join("older.txt"), b"keep me");
    }
    if rng.chance(35) {
        let root = &selection.paths[0];
        let name = root.file_name().unwrap();
        let place = downloads.join(sender).join(name);
        if root.is_dir() {
            write(&place.join("older inside.txt"), b"keep me too");
        } else {
            write(&place, b"an older file with the same name");
        }
    }
}

async fn simulate(seed: usize) -> Result<String, String> {
    let mut rng = Rng::new(seed as u64);
    let what = situation(&mut rng);
    let root = TestDir::new("sim");
    let alice = Node::start("Alice", root.join("alice in")).await;
    let bob = Node::start("Bob", root.join("bob in")).await;
    let result = match what {
        Situation::SeveralAtOnce | Situation::BothWays => several(&mut rng, what, &root, &alice, &bob).await,
        _ => single(&mut rng, what, &root, &alice, &bob).await,
    };
    let outcome = result.map_err(|error| format!("{what:?}: {error}"))?;
    alice.problems().map_err(|error| format!("{what:?}, sender: {error}"))?;
    bob.problems().map_err(|error| format!("{what:?}, receiver: {error}"))?;
    Ok(format!("{what:?} -> {outcome}"))
}

async fn several(rng: &mut Rng, what: Situation, root: &TestDir, alice: &Node, bob: &Node) -> Result<String, String> {
    let count = rng.range(2, 5);
    let mut jobs = Vec::new();
    for index in 0..count {
        let selection = make_selection(rng, &root.join(&format!("out {index}")), &format!("job{index} "));
        let reverse = what == Situation::BothWays && index % 2 == 1;
        let (from, to) = if reverse { (bob, alice) } else { (alice, bob) };
        let id = from.send(to.port(), &selection.paths);
        jobs.push((reverse, id, selection));
    }
    for (reverse, id, _) in &jobs {
        let to = if *reverse { alice } else { bob };
        to.offer(id).await?;
        to.engine.respond_offer(id, true)?;
    }
    for (reverse, id, _) in &jobs {
        let (from, to) = if *reverse { (bob, alice) } else { (alice, bob) };
        let (sent, received) = (from.end(id).await?, to.end(id).await?);
        check(sent.status == "completed" && received.status == "completed", || {
            format!("{} / {}: {:?} {:?}", sent.status, received.status, sent.error, received.error)
        })?;
    }
    for reverse in [false, true] {
        let to = if reverse { alice } else { bob };
        let mut wanted: Vec<_> = jobs.iter().filter(|job| job.0 == reverse).flat_map(|job| expected(&job.2)).collect();
        wanted.sort();
        check_disk(&to.downloads, &Default::default(), |arrived| {
            check(arrived == wanted, || format!("wrong files: wanted {wanted:?}, got {arrived:?}"))
        })?;
    }
    Ok("completed".into())
}

async fn single(rng: &mut Rng, what: Situation, root: &TestDir, alice: &Node, bob: &Node) -> Result<String, String> {
    let selection = make_selection(rng, &root.join("out"), "");
    older_files(rng, &bob.downloads, "Alice", &selection);
    let before = tree(&bob.downloads);
    let wanted = expected(&selection);
    let mut link = random_link(rng);
    // One byte at a time is only affordable for small selections.
    if link.piece > 0 && link.piece < 1_000 && selection.bytes > 60_000 {
        link.piece = 1_000;
    }
    // Everything the sender transmits before the first file: handshake, hello
    // and the list. Roughly 100 bytes per listed item.
    let intro = 400 + 110 * selection.files.len() as u64;
    let position = intro + (selection.bytes as f64 * rng.fraction()) as u64;
    match what {
        Situation::LinkCut | Situation::SentAgainAfterCut => link.cut_at = Some(position),
        Situation::BitFlipped => link.flip_at = Some(position),
        Situation::LinkCutWhileWaiting => {}
        _ => {}
    }
    let network = proxy(bob.port(), link).await;
    let id = alice.send(network.port, &selection.paths);

    // An offer may never appear when the link breaks during the list.
    let offered = bob
        .until("the offer or the end", |s| {
            if s.offers.iter().any(|offer| offer.id == id) {
                return Some(true);
            }
            alice.transfer(&id).is_some_and(|t| t.finished_at.is_some()).then_some(false)
        })
        .await?;
    if !offered {
        let sent = alice.end(&id).await?;
        check(matches!(what, Situation::LinkCut | Situation::SentAgainAfterCut | Situation::BitFlipped), || {
            format!("no offer arrived: {:?}", sent.error)
        })?;
        check(sent.status == "failed", || format!("sender shows {}", sent.status))?;
        check_disk(&bob.downloads, &before, |arrived| check(arrived.is_empty(), || "files without an offer".into()))?;
        return Ok("failed before the offer".into());
    }

    match what {
        Situation::Declined => {
            bob.engine.respond_offer(&id, false)?;
            let sent = alice.end(&id).await?;
            check(sent.status == "declined" && sent.can_retry, || format!("sender shows {}", sent.status))?;
            check(bob.transfer(&id).is_none(), || "a declined offer became a transfer".into())?;
            check(tree(&bob.downloads) == before, || "declining changed the disk".into())?;
            return Ok("declined".into());
        }
        Situation::SenderCancelsWhileWaiting => {
            alice.engine.cancel_transfer(&id)?;
            let sent = alice.end(&id).await?;
            check(sent.status == "cancelled", || format!("sender shows {}", sent.status))?;
            bob.until("the offer to go away", |s| s.offers.is_empty().then_some(())).await?;
            check(bob.engine.respond_offer(&id, true).is_err(), || "a withdrawn offer was accepted".into())?;
            check(tree(&bob.downloads) == before, || "a withdrawn offer changed the disk".into())?;
            return Ok("withdrawn".into());
        }
        Situation::SourceShrinks | Situation::SourceGrows | Situation::SourceDeleted if !selection.files.is_empty() => {
            return source_changes(rng, what, alice, bob, &id, &selection, &before).await;
        }
        _ => {}
    }

    bob.engine.respond_offer(&id, true)?;
    if matches!(what, Situation::SenderCancels | Situation::ReceiverCancels) {
        network.reached(position).await;
        let node = if what == Situation::SenderCancels { alice } else { bob };
        // Refused only when it already ended, which the checks below handle.
        let _ = node.engine.cancel_transfer(&id);
    }
    let sent = alice.end(&id).await?;
    let received = bob.end(&id).await?;
    let screens = format!("{} / {}", sent.status, received.status);
    let explain = || format!("{screens}: {:?} {:?}", sent.error, received.error);

    match what {
        Situation::Smooth | Situation::LinkCutWhileWaiting | Situation::SourceShrinks | Situation::SourceGrows | Situation::SourceDeleted => {
            check(screens == "completed / completed", explain)?;
        }
        Situation::SenderCancels | Situation::ReceiverCancels => {
            check(sent.status == received.status, || format!("the two screens disagree: {}", explain()))?;
            check(matches!(sent.status.as_str(), "cancelled" | "completed"), explain)?;
        }
        Situation::BitFlipped => {
            // A flipped bit in the very last bytes can miss the connection.
            check(screens == "failed / failed" || screens == "completed / completed", explain)?;
        }
        _ => {
            // Losing only the final confirmation is the one legitimate mismatch.
            check(matches!(screens.as_str(), "failed / failed" | "failed / completed" | "completed / completed"), explain)?;
        }
    }

    check_disk(&bob.downloads, &before, |arrived| match received.status.as_str() {
        "completed" => check(arrived == wanted, || format!("wrong files: wanted {wanted:?}, got {arrived:?}")),
        "cancelled" => check(arrived.is_empty(), || format!("cancelled, but kept {arrived:?}")),
        _ => {
            check(arrived.len() == received.files_done, || {
                format!("{} files on disk, {} reported", arrived.len(), received.files_done)
            })?;
            check(arrived.iter().all(|file| wanted.contains(file)), || "a kept file is not intact".into())
        }
    })?;

    if what == Situation::SentAgainAfterCut && sent.can_retry {
        // The laptop is reachable again, but under the address used before.
        let again = proxy_on(network.port, bob.port()).await;
        if again {
            let snapshot = alice.engine.retry_transfer(&id)?;
            let new = snapshot.transfers.last().unwrap().id.clone();
            bob.offer(&new).await?;
            bob.engine.respond_offer(&new, true)?;
            let (sent, received) = (alice.end(&new).await?, bob.end(&new).await?);
            check(sent.status == "completed" && received.status == "completed", || {
                format!("sending again ended {} / {}", sent.status, received.status)
            })?;
            return Ok("completed on the second try".into());
        }
    }
    Ok(screens)
}

/// Listen on the same port again. False if something else took it meanwhile.
async fn proxy_on(port: u16, target: u16) -> bool {
    let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await else { return false };
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut server = tokio::net::TcpStream::connect(("127.0.0.1", target)).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    });
    true
}

/// One file changes on the sender's disk after the list was made.
async fn source_changes(
    rng: &mut Rng,
    what: Situation,
    alice: &Node,
    bob: &Node,
    id: &str,
    selection: &Selection,
    before: &std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    let (changed, path, size) = rng.pick(&selection.files).clone();
    let bytes = std::fs::read(&path).unwrap();
    match what {
        Situation::SourceShrinks => write(&path, &bytes[..size / 2]),
        Situation::SourceGrows => write(&path, &[bytes.as_slice(), b"more"].concat()),
        _ => std::fs::remove_file(&path).unwrap(),
    }
    let still_the_same = what == Situation::SourceShrinks && size / 2 == size;
    let wanted: Vec<_> = expected(selection).into_iter().filter(|(rel, _)| *rel != changed || still_the_same).collect();
    bob.engine.respond_offer(id, true)?;
    let (sent, received) = (alice.end(id).await?, bob.end(id).await?);
    let only = selection.files.len() == 1 && !still_the_same;
    let status = if only { "failed" } else { "completed" };
    check(sent.status == status && received.status == status, || {
        format!("{} / {}: {:?} {:?}", sent.status, received.status, sent.error, received.error)
    })?;
    if !still_the_same {
        for (side, view) in [("sender", &sent), ("receiver", &received)] {
            check(view.skipped_count == 1 && view.skipped[0].path == changed, || {
                format!("the {side} lists {:?} as left out", view.skipped)
            })?;
        }
    }
    check_disk(&bob.downloads, before, |arrived| {
        check(arrived == wanted, || format!("wrong files: wanted {wanted:?}, got {arrived:?}"))
    })?;
    Ok(if only { "failed, nothing left to send" } else { "completed without that file" }.into())
}

#[tokio::test(flavor = "multi_thread")]
async fn simulations() {
    let names = (0..RUNS).map(|seed| format!("seed-{seed:04}")).collect();
    run_all("simulations", RUNS, names, simulate).await;
}
