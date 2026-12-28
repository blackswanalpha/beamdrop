//! 300 experiments. Each changes one thing in steps, states what should
//! happen, and measures whether it does: file sizes around the block limits,
//! file counts, the byte where a link breaks or a bit flips, link quality, the
//! moment of a cancel, parallel transfers and folder depth.

mod lab;

use lab::*;
use std::path::PathBuf;

const CHUNK: u64 = 59_000;
const FILES: u64 = 6;
const FILE_SIZE: u64 = 200_000;

#[derive(Clone, Debug)]
enum Experiment {
    /// One file of exactly this size arrives intact.
    Size(u64),
    /// This many files of this size arrive intact.
    Count(u64, u64),
    /// The link breaks after this share of the transfer: both sides fail and
    /// exactly the files that were complete are kept, in order.
    CutAt(u64),
    /// One bit flips at this share: wrong content is never kept.
    FlipAt(u64),
    /// Delay, rate and piece size change the speed, never the result.
    Network(Link),
    /// Cancelling at this share (sender or receiver) leaves both screens
    /// agreeing with each other and with the disk.
    CancelAt { sender: bool, percent: u64 },
    /// This many transfers at once, in both directions.
    Parallel(u64),
    /// Folders nested this deep, with an empty one at the bottom.
    Depth(u64),
}

fn plan() -> Vec<Experiment> {
    let mut plan = Vec::new();
    // 60: around one frame, one disk block, and the read-ahead limit.
    for blocks in [1, 2, 3, 15, 16, 17, 31, 32, 33, 64] {
        for delta in [-2i64, -1, 0, 1, 2, 777] {
            plan.push(Experiment::Size((blocks * CHUNK) .checked_add_signed(delta).unwrap()));
        }
    }
    // 40
    for count in [1, 2, 3, 5, 10, 25, 50, 100, 200, 400] {
        for size in [0, 1, 100, 5_000] {
            plan.push(Experiment::Count(count, size));
        }
    }
    // 60 + 50
    plan.extend((0..60).map(|step| Experiment::CutAt(step * 1000 / 60)));
    plan.extend((0..50).map(|step| Experiment::FlipAt(step * 1000 / 50)));
    // 30
    for delay_ms in [0, 2, 10, 40, 120] {
        for rate in [0, 30_000_000, 3_000_000] {
            for piece in [0, 1_460] {
                plan.push(Experiment::Network(Link { delay_ms, rate, piece, ..Default::default() }));
            }
        }
    }
    // 40
    for percent in 0..20 {
        plan.push(Experiment::CancelAt { sender: true, percent: percent * 100 / 19 });
        plan.push(Experiment::CancelAt { sender: false, percent: percent * 100 / 19 });
    }
    // 10 + 10
    plan.extend((1..=10).map(Experiment::Parallel));
    plan.extend((1..=10).map(|step| Experiment::Depth(step * 4)));
    plan
}

struct Pair {
    root: TestDir,
    alice: Node,
    bob: Node,
}

async fn pair() -> Pair {
    let root = TestDir::new("exp");
    let alice = Node::start("Alice", root.join("alice in")).await;
    let bob = Node::start("Bob", root.join("bob in")).await;
    Pair { root, alice, bob }
}

fn check(ok: bool, message: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(message()) }
}

/// Files on the receiver's disk, without the sender's folder in front.
fn arrived(node: &Node) -> Vec<(String, String)> {
    let mut list: Vec<_> = tree(&node.downloads)
        .into_iter()
        .filter(|(path, _)| !path.ends_with('/'))
        .map(|(path, hash)| (path.split_once('/').unwrap().1.to_string(), hash))
        .collect();
    list.sort();
    list
}

fn listed(folder: &std::path::Path) -> Vec<(String, String)> {
    let mut list: Vec<_> = tree(folder).into_iter().filter(|(path, _)| !path.ends_with('/')).collect();
    list.sort();
    list
}

/// Accept and wait for both sides. None when no offer ever arrived.
async fn finish(p: &Pair, id: &str) -> Result<Option<(String, String)>, String> {
    let offered = p
        .bob
        .until("the offer or the end", |s| {
            if s.offers.iter().any(|offer| offer.id == id) {
                return Some(true);
            }
            p.alice.transfer(id).is_some_and(|t| t.finished_at.is_some()).then_some(false)
        })
        .await?;
    if !offered {
        return Ok(None);
    }
    p.bob.engine.respond_offer(id, true)?;
    let (sent, received) = (p.alice.end(id).await?, p.bob.end(id).await?);
    Ok(Some((sent.status, received.status)))
}

fn six_files(p: &Pair) -> PathBuf {
    let docs = p.root.join("out").join("Docs");
    for index in 0..FILES {
        write(&docs.join(format!("{index}.bin")), &content(index, FILE_SIZE as usize));
    }
    docs
}

async fn run(experiment: Experiment) -> Result<String, String> {
    let p = pair().await;
    let out = p.root.join("out");
    let both = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
    let result = match experiment {
        Experiment::Size(size) => {
            let file = out.join("one.bin");
            write(&file, &content(size, size as usize));
            let id = p.alice.send(p.bob.port(), &[file]);
            let end = finish(&p, &id).await?;
            check(end == both("completed", "completed"), || format!("{end:?}"))?;
            check(arrived(&p.bob) == listed(&out), || "the file differs".into())?;
            let view = p.bob.transfer(&id).unwrap();
            check(view.bytes_transferred == size && view.total_bytes == size, || format!("{view:?}"))?;
            "size: intact"
        }
        Experiment::Count(count, size) => {
            for index in 0..count {
                write(&out.join("Docs").join(format!("{index}.bin")), &content(index, size as usize));
            }
            let id = p.alice.send(p.bob.port(), &[out.join("Docs")]);
            let end = finish(&p, &id).await?;
            check(end == both("completed", "completed"), || format!("{end:?}"))?;
            check(arrived(&p.bob) == listed(&out), || "the files differ".into())?;
            let view = p.bob.transfer(&id).unwrap();
            check(view.files_done as u64 == count, || format!("{} files counted", view.files_done))?;
            "count: all intact"
        }
        Experiment::CutAt(share) => {
            let docs = six_files(&p);
            let link = Link { cut_at: Some(FILES * FILE_SIZE * share / 1000), ..Default::default() };
            let network = proxy(p.bob.port(), link).await;
            let id = p.alice.send(network.port, &[docs]);
            let end = finish(&p, &id).await?;
            let kept = arrived(&p.bob);
            check(p.alice.end(&id).await?.status == "failed", || format!("{end:?}"))?;
            check(end.is_none() || end == both("failed", "failed"), || format!("{end:?}"))?;
            let wanted: Vec<_> = listed(&out).into_iter().take(kept.len()).collect();
            check(kept == wanted, || format!("kept {kept:?}"))?;
            // Frames add under 1%, so the number of complete files is known to
            // within the one file the cut landed in.
            let sent = (FILES * share / 1000) as usize;
            check(kept.len() == sent || kept.len() + 1 == sent, || format!("{} files kept, {sent} were sent", kept.len()))?;
            "cut: complete files kept"
        }
        Experiment::FlipAt(share) => {
            let docs = six_files(&p);
            let link = Link { flip_at: Some(FILES * FILE_SIZE * share / 1000), ..Default::default() };
            let network = proxy(p.bob.port(), link).await;
            let id = p.alice.send(network.port, &[docs]);
            let end = finish(&p, &id).await?;
            check(p.alice.end(&id).await?.status == "failed", || format!("{end:?}"))?;
            check(end.is_none() || end == both("failed", "failed"), || format!("{end:?}"))?;
            let wanted = listed(&out);
            check(arrived(&p.bob).iter().all(|file| wanted.contains(file)), || "a damaged file was kept".into())?;
            "flip: caught"
        }
        Experiment::Network(link) => {
            let docs = six_files(&p);
            let network = proxy(p.bob.port(), link).await;
            let id = p.alice.send(network.port, &[docs]);
            let end = finish(&p, &id).await?;
            check(end == both("completed", "completed"), || format!("{end:?}"))?;
            check(arrived(&p.bob) == listed(&out), || "the files differ".into())?;
            "network: intact"
        }
        Experiment::CancelAt { sender, percent } => {
            let docs = six_files(&p);
            let link = Link { rate: 12_000_000, ..Default::default() };
            let network = proxy(p.bob.port(), link).await;
            let id = p.alice.send(network.port, &[docs]);
            p.bob.offer(&id).await?;
            p.bob.engine.respond_offer(&id, true)?;
            network.reached(FILES * FILE_SIZE * percent / 100).await;
            let node = if sender { &p.alice } else { &p.bob };
            let _ = node.engine.cancel_transfer(&id);
            let (sent, received) = (p.alice.end(&id).await?.status, p.bob.end(&id).await?.status);
            check(sent == received, || format!("the screens disagree: {sent} / {received}"))?;
            let kept = arrived(&p.bob).len() as u64;
            let wanted = if received == "completed" { FILES } else { 0 };
            check(kept == wanted, || format!("{received}, but {kept} files on disk"))?;
            if received == "completed" { "cancel: too late, completed" } else { "cancel: nothing left" }
        }
        Experiment::Parallel(count) => {
            let mut jobs = Vec::new();
            for index in 0..count {
                let folder = out.join(format!("{}", index % 2)).join(format!("Batch {index}"));
                for file in 0..12 {
                    write(&folder.join(format!("{file}.bin")), &content(index * 100 + file, 30_000));
                }
                let (from, to) = if index % 2 == 0 { (&p.alice, &p.bob) } else { (&p.bob, &p.alice) };
                jobs.push((from, to, from.send(to.port(), &[folder])));
            }
            for (_, to, id) in &jobs {
                to.offer(id).await?;
                to.engine.respond_offer(id, true)?;
            }
            for (from, to, id) in &jobs {
                let end = (from.end(id).await?.status, to.end(id).await?.status);
                check(Some(&end) == both("completed", "completed").as_ref(), || format!("{end:?}"))?;
            }
            check(arrived(&p.bob) == listed(&out.join("0")), || "files to Bob differ".into())?;
            check(arrived(&p.alice) == listed(&out.join("1")), || "files to Alice differ".into())?;
            "parallel: all intact"
        }
        Experiment::Depth(depth) => {
            let deep = (0..depth).fold(out.join("Deep"), |path, level| path.join(format!("level {level}")));
            write(&deep.join("bottom.txt"), b"down here");
            std::fs::create_dir_all(deep.join("empty")).unwrap();
            let id = p.alice.send(p.bob.port(), &[out.join("Deep")]);
            let end = finish(&p, &id).await?;
            check(end == both("completed", "completed"), || format!("{end:?}"))?;
            check(tree(&p.bob.downloads.join("Alice")) == tree(&out), || "the folders differ".into())?;
            "depth: same structure"
        }
    };
    if tree(&p.bob.downloads).keys().any(|path| path.contains(".beamdrop-")) {
        return Err("a temporary folder was left behind".into());
    }
    p.alice.problems()?;
    p.bob.problems()?;
    Ok(result.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn experiments() {
    let plan = plan();
    let names = plan.iter().enumerate().map(|(index, e)| format!("exp-{index:03} {e:?}")).collect();
    run_all("experiments", 300, names, move |index| run(plan[index].clone())).await;
}
