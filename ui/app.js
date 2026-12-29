/* BeamDrop frontend: shows the Rust core's state and sends it commands.
 *
 * Rendering rules that keep a running transfer steady:
 *  - Snapshots carry a revision. One older than what is shown is ignored, since
 *    command replies and events can overtake each other.
 *  - At most one render per animation frame.
 *  - Elements are created once per item and then patched, never rebuilt, so
 *    buttons stay clickable, focus stays put, and animations don't restart.
 *  - A button that a render has just put somewhere ignores presses for a moment.
 */
(() => {
  "use strict";

  const tauri = window.__TAURI__ || {};
  const invoke = tauri.core && tauri.core.invoke;
  const $ = (id) => document.getElementById(id);

  const ACTIVE = new Set(["preparing", "connecting", "waiting", "transferring"]);
  const PLATFORM = { windows: "Windows", macos: "macOS", linux: "Linux", android: "Android" };

  const SPLASH_MS = 1200; // shortest time the splash is up, counted from page load
  const SPLASH_LEAVE_MS = 560; // a little over the .splash-half transition
  const SETTLE_MS = 500; // longer than it takes to stop a press, or to double-click

  let shown = null;
  let update = { revision: -1, status: "idle" };
  let postponed = null; // version the user chose to install later
  let renderQueued = false;
  const statuses = new Map(); // transfer id -> last status, for notifications
  const busyPeers = new Set();
  const busyOffers = new Set();
  const cancelling = new Set();
  const retrying = new Set();
  const movedAt = new WeakMap(); // card button -> when it last appeared or moved
  let tooSoon = false; // whether the last press came before its button had settled
  let lastPress = null; // action of the last press that counted
  let focused = null; // what the person last moved the focus to
  let focusRing = false; // whether they did it with the keyboard
  let dragTarget = null;

  // ---------- formatting ----------
  const number = (value) => Number(value || 0).toLocaleString();
  const files = (count) => `${number(count)} ${count === 1 ? "file" : "files"}`;

  /** What arrived. An offer may hold nothing but empty folders. */
  const delivered = (t) => (t.filesDone ? files(t.filesDone) : t.filesCount ? "No files" : "Empty folders");

  function bytes(value) {
    let n = Number(value) || 0;
    if (n < 1024) return `${Math.round(n)} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let i = -1;
    do { n /= 1024; i += 1; } while (n >= 1024 && i < units.length - 1);
    return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[i]}`;
  }

  function duration(seconds) {
    const s = Math.max(1, Math.round(seconds));
    if (s < 60) return `${s} s`;
    if (s < 3600) return s % 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s / 60} min`;
    return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  }

  // Coarser steps for longer waits, so the estimate doesn't flicker.
  function timeLeft(seconds) {
    if (seconds < 10) return duration(seconds);
    if (seconds < 60) return duration(Math.ceil(seconds / 5) * 5);
    if (seconds < 600) return duration(Math.ceil(seconds / 15) * 15);
    if (seconds < 3600) return `${Math.ceil(seconds / 60)} min`;
    return duration(Math.ceil(seconds / 300) * 300);
  }

  /** The time, with the date in front once it is no longer today. */
  function when(ms) {
    const date = new Date(ms);
    const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (date.toDateString() === new Date().toDateString()) return time;
    return `${date.toLocaleDateString([], { day: "numeric", month: "short" })}, ${time}`;
  }
  const fileName = (path) => String(path || "").split("/").pop();
  const errorText = (error) => (typeof error === "string" ? error : (error && error.message) || "Something went wrong.");

  /** Text to show, without the characters that reverse the letters after them.
   * They make "exe.gpj" read as "jpg.exe", and names come from other devices.
   * Everything written to the page goes through this. Commands get the real name. */
  const plain = (text) => String(text).replace(/[\u202A-\u202E\u2066-\u2069]/g, "");

  // ---------- patching the page ----------
  function setText(node, value) {
    const text = plain(value);
    if (node.textContent !== text) node.textContent = text;
  }
  function setAttr(node, name, value) {
    const text = plain(value);
    if (node.getAttribute(name) !== text) node.setAttribute(name, text);
  }
  function setClass(node, value) {
    if (node.className !== value) node.className = value;
  }

  function create(templateId, id) {
    const node = $(templateId).content.firstElementChild.cloneNode(true);
    node.dataset.id = id;
    node.parts = {};
    node.querySelectorAll("[data-f]").forEach((part) => { node.parts[part.dataset.f] = part; });
    return node;
  }

  /** Keep one element per item, in order, touching only what changed. */
  function sync(container, items, templateId, patch) {
    const existing = new Map([...container.children].map((node) => [node.dataset.id, node]));
    const wanted = new Set(items.map((item) => item.id));
    existing.forEach((node, id) => { if (!wanted.has(id)) node.remove(); });
    items.forEach((item, index) => {
      const node = existing.get(item.id) || create(templateId, item.id);
      patch(node, node.parts, item);
      if (container.children[index] !== node) container.insertBefore(node, container.children[index] || null);
    });
  }

  function fillList(list, key, rows) {
    if (list.dataset.key === key) return;
    list.dataset.key = key;
    list.replaceChildren(...rows().map((cells) => {
      const li = document.createElement("li");
      cells.forEach((cell) => {
        const span = document.createElement("span");
        span.textContent = plain(cell);
        li.append(span);
      });
      return li;
    }));
  }

  // ---------- state ----------
  function accept(snapshot) {
    if (!snapshot || !snapshot.local) return;
    if (shown && snapshot.revision <= shown.revision) return;
    const first = !shown;
    shown = snapshot;
    notify(snapshot.transfers, first);
    queueRender();
  }

  function queueRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => {
      renderQueued = false;
      if (shown) draw();
    });
  }

  function notify(transfers, first) {
    const present = new Set();
    for (const t of transfers) {
      present.add(t.id);
      const before = statuses.get(t.id);
      statuses.set(t.id, t.status);
      if (!ACTIVE.has(t.status)) cancelling.delete(t.id);
      if (first || !before || before === t.status) continue;
      if (t.status === "completed" && t.direction === "receive") {
        toast(`${delivered(t)} from ${t.peerName} saved.`, "", ["Open folder", () => openPath(t.savePath)]);
      } else if (t.status === "completed") {
        toast(`${t.peerName} received ${delivered(t).toLowerCase()}.`);
      } else if (t.status === "failed") {
        toast(t.direction === "send" ? `Sending to ${t.peerName} failed.` : `Receiving from ${t.peerName} failed.`, "error");
      }
    }
    for (const id of statuses.keys()) if (!present.has(id)) statuses.delete(id);
  }

  async function call(command, args) {
    if (!invoke) throw new Error("BeamDrop's desktop bridge is not available.");
    const result = await invoke(command, args || {});
    accept(result);
    return result;
  }

  // ---------- steady buttons ----------
  // A render can slide a button under a press that was meant for another one,
  // such as Accept to where Cancel was. Accepting files must never happen that way.
  const cardButtons = () => [...document.querySelectorAll("[data-action]")];

  function place(button) {
    const { left, top } = button.getBoundingClientRect();
    return `${left} ${top}`;
  }

  function unsettle(buttons) {
    buttons.forEach((button) => movedAt.set(button, performance.now()));
  }

  function draw() {
    const before = new Map(cardButtons().map((button) => [button, place(button)]));
    keepFocus(() => render(shown));
    unsettle(cardButtons().filter((button) => before.get(button) !== place(button)));
  }

  function judgePress(event) {
    const button = event.target.closest("[data-action]");
    const action = button && button.dataset.action;
    // Quick presses on the × of finished rows are meant for one row after another.
    const nextRow = action === "dismiss-transfer" && lastPress === action;
    tooSoon = Boolean(button) && !nextRow && performance.now() - movedAt.get(button) < SETTLE_MS;
    lastPress = tooSoon ? null : action;
    // Someone clicking impatiently has to stop first.
    if (tooSoon) unsettle([button]);
  }

  // ---------- focus ----------
  /** Focus is lost when its card is moved or removed, or its button is disabled for
   * a while. Put it back, or on the card that comes next. That is the card and not
   * a button in it, so that Enter pressed twice can't answer or cancel anything else.
   * After the last card it goes to the part of the window that the card was in. */
  function keepFocus(change) {
    const card = focused && focused.closest("[data-id]");
    const list = card && card.parentElement;
    const index = list ? [...list.children].indexOf(card) : -1;
    change();
    if (!list || document.activeElement !== document.body) return;
    const next = card.isConnected ? focused
      : document.querySelector(`[data-id="${CSS.escape(card.dataset.id)}"]`)
        || list.children[index] || list.lastElementChild || list.closest(".nearby, .stage");
    if (next !== focused) next.tabIndex = -1;
    next.focus({ preventScroll: !focusRing });
  }

  // ---------- rendering ----------
  function render(state) {
    const { local, peers, transfers } = state;
    const offers = state.offers.filter((offer) => !transfers.some((t) => t.id === offer.id));
    const live = transfers.filter((t) => ACTIVE.has(t.status)).sort((a, b) => a.createdAt - b.createdAt);
    const done = transfers.filter((t) => !ACTIVE.has(t.status)).sort((a, b) => b.finishedAt - a.finishedAt);

    const title = offers.length
      ? `${plain(offers[0].fromName)} wants to send files – BeamDrop`
      : live.length === 1 && live[0].status === "transferring" ? `${percent(live[0])}% – BeamDrop` : "BeamDrop";
    if (document.title !== title) document.title = title;

    setText($("local-name"), local.name);
    setText($("local-address"), reachableAt(local));
    $("copy-address-btn").disabled = !local.addresses.length;
    showBanner(state.warning);
    renderUpdate(offers.length + live.length > 0);

    sync($("peers"), peers, "tpl-peer", patchPeer);
    const searching = local.discoveryPort > 0; // 0 if discovery couldn't start
    $("searching").hidden = peers.length > 0;
    $("searching").querySelector("i").hidden = !searching;
    setText($("searching").querySelector("span"), searching
      ? "Searching your Wi-Fi. Open BeamDrop on the other laptop."
      : "BeamDrop can't search for devices right now. Enter the other device's direct address below.");

    renderIdle(peers, searching, offers.length + live.length === 0, done.length > 0);
    sync($("offers"), offers, "tpl-offer", patchOffer);
    sync($("live"), live, "tpl-live", patchLive);
    sync($("rows"), done, "tpl-row", patchRow);
    $("history").hidden = done.length === 0;
    if ($("settings").open) renderSettings(local);
  }

  /** Without a network the engine reports 127.0.0.1, which is of no use on another device. */
  const reachableAt = (local) => (local.addresses.length ? local.directAddress : "No network");

  function showBanner(message) {
    setText($("banner").querySelector("span"), message || "");
    $("banner").hidden = !message;
  }

  function acceptUpdate(view) {
    if (!view || view.revision < update.revision) return;
    update = view;
    queueRender();
  }

  /** The bar that offers a new version. Installing restarts the app, so it waits for transfers. */
  function renderUpdate(busy) {
    const { status, version, percent: done, error } = update;
    const working = status === "downloading" || status === "installing";
    $("update").hidden = !working && (status !== "available" || version === postponed);
    let title = `BeamDrop ${version} is available.`;
    let text = busy ? "You can install it when nothing is being sent or received." : `You have ${shown.local.version}.`;
    if (error) text = error;
    if (status === "downloading") { title = `Downloading BeamDrop ${version}`; text = `${done || 0}%`; }
    if (status === "installing") { title = `Installing BeamDrop ${version}.`; text = "BeamDrop will close and open again."; }
    setText($("update-title"), title);
    setText($("update-text"), text);
    $("update-later-btn").hidden = working;
    $("update-install-btn").hidden = working;
    $("update-install-btn").disabled = busy;
  }

  function renderIdle(peers, searching, visible, compact) {
    const idle = $("idle");
    idle.hidden = !visible;
    setClass(idle, compact ? "idle small" : "idle");
    let title = "Open BeamDrop on the other laptop";
    let text = "Connect both laptops to the same Wi-Fi. The other one appears on the left, ready to receive files.";
    if (peers.length === 1) {
      title = `Drop files here to send them to ${peers[0].name}`;
      text = "Or choose Send files or Folder on the left. Whole folders keep their structure, however many documents they hold.";
    } else if (peers.length > 1) {
      title = "Drop files onto a laptop to send them";
      text = `${number(peers.length)} laptops are ready to receive. Whole folders keep their structure, however many documents they hold.`;
    } else if (!searching) {
      title = "Enter the other device's direct address";
      text = "BeamDrop can't find devices by itself right now. Connect both to the same Wi-Fi, open BeamDrop on the other one, and type the address below its name into the field at the bottom left.";
    }
    setText($("idle-title"), title);
    setText($("idle-text"), text);
  }

  function patchPeer(node, p, peer) {
    const busy = busyPeers.has(peer.id);
    setClass(node, dragTarget === peer.id ? "peer target" : "peer");
    setText(p.name, peer.name);
    setText(p.meta, [PLATFORM[peer.platform], peer.isManual ? `${peer.address}:${peer.port}` : peer.address].filter(Boolean).join(", "));
    p.remove.hidden = !peer.isManual;
    p.files.disabled = busy;
    p.folder.disabled = busy;
  }

  const KINDS = {
    pdf: "pdf", doc: "doc", docx: "doc", odt: "doc", rtf: "doc",
    xls: "sheet", xlsx: "sheet", ods: "sheet", csv: "sheet",
    ppt: "slides", pptx: "slides", odp: "slides",
    jpg: "image", jpeg: "image", png: "image", heic: "image", webp: "image", gif: "image",
  };

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = plain(text);
    return node;
  }

  /** The type badge for a file, and its name split so that only the start is shortened. */
  function fileLabel(name) {
    name = plain(name);
    const dot = name.lastIndexOf(".");
    const ext = dot > 0 && name.length - dot <= 6 ? name.slice(dot + 1) : "";
    const kind = KINDS[ext.toLowerCase()];
    const chars = Array.from(name);
    const tail = chars.length > 24 ? 14 : 0;
    return {
      className: kind ? `kind ${kind}` : "kind",
      type: ext ? ext.toUpperCase() : "File",
      start: chars.slice(0, chars.length - tail).join(""),
      end: tail ? chars.slice(-tail).join("") : "",
    };
  }

  /** One file: type, name shortened in the middle so its ending stays readable, size. */
  function offerFile(name, size) {
    const li = element("li");
    const parts = fileLabel(name);
    li.append(element("span", parts.className, parts.type));
    const label = element("span", "name");
    label.title = plain(name);
    label.append(element("span", "", parts.start), element("span", "", parts.end));
    li.append(label, element("span", "size", bytes(size)));
    return li;
  }

  /** Files listed under the folder they are in, so its name appears once. */
  function offerFiles(offer) {
    const folders = new Map();
    for (const file of offer.files) {
      const slash = file.path.lastIndexOf("/");
      const folder = slash < 0 ? "" : file.path.slice(0, slash);
      if (!folders.has(folder)) folders.set(folder, element("ul"));
      folders.get(folder).append(offerFile(file.path.slice(slash + 1), file.size));
    }
    const nodes = [];
    for (const [folder, list] of folders) {
      if (folder) {
        const heading = element("h3");
        const icon = $("tpl-peer").content.querySelector('[data-f="folder"] svg').cloneNode(true);
        heading.append(icon, element("span", "", folder.replaceAll("/", " / ")));
        nodes.push(heading);
      }
      nodes.push(list);
    }
    if (offer.moreFiles) nodes.push(element("p", "more", `and ${files(offer.moreFiles).replace(" ", " more ")}`));
    return nodes;
  }

  function patchOffer(node, p, offer) {
    const busy = busyOffers.has(offer.id);
    setText(p.title, `${offer.fromName} wants to send`);
    setText(p.total, offer.filesCount || !offer.dirsCount
      ? `${files(offer.filesCount)}, ${bytes(offer.totalBytes)}`
      : `${number(offer.dirsCount)} empty ${offer.dirsCount === 1 ? "folder" : "folders"}`);
    p.files.hidden = !offer.filesCount;
    if (p.files.dataset.key !== offer.id) {
      p.files.dataset.key = offer.id;
      p.files.replaceChildren(...offerFiles(offer));
    }
    // Let long paths wrap after a backslash instead of inside a folder name.
    if (p.folder.dataset.path !== shown.local.downloadDir) {
      p.folder.dataset.path = shown.local.downloadDir;
      p.folder.replaceChildren(...shown.local.downloadDir.split(/(?<=[\\/])/).flatMap((part) => [part, element("wbr")]));
    }
    p.accept.disabled = busy;
    p.decline.disabled = busy;
  }

  /** From 0 to 1. Empty files count one by one, and empty folders need no time at all. */
  function progress(t) {
    if (t.totalBytes) return Math.min(1, t.bytesTransferred / t.totalBytes);
    return t.filesCount ? (t.filesDone + t.skippedCount) / t.filesCount : 1;
  }
  const percent = (t) => Math.floor(progress(t) * 100);

  function patchLive(node, p, t) {
    const sending = t.direction === "send";
    const running = t.status === "transferring";
    const stopping = cancelling.has(t.id);
    const allSent = sending && running && progress(t) === 1;
    setText(p.title, sending ? `Sending to ${t.peerName}` : `Receiving from ${t.peerName}`);
    setText(p.cancel, stopping ? "Cancelling…" : "Cancel");
    p.cancel.disabled = stopping;

    let readout = `${percent(t)}%`;
    if (t.status === "preparing") readout = sending ? "Reading the selected files" : "Preparing the folder";
    if (t.status === "connecting") readout = `Connecting to ${t.peerName}`;
    if (t.status === "waiting") readout = "Waiting for them to accept";
    setText(p.readout, readout);
    setClass(p.total, running ? "live-total" : "live-total words");
    const speed = running ? t.speedBps : 0;
    const remaining = t.totalBytes - t.bytesTransferred;
    let left = speed > 0 && remaining > 0 ? `${timeLeft(remaining / speed)} left` : "";
    if (allSent) left = `Waiting for ${t.peerName} to finish saving`;
    setText(p.left, left);

    setClass(p.bar, running ? "bar" : "bar waiting");
    if (running) {
      setAttr(p.bar, "aria-valuenow", String(percent(t)));
      const scale = `scaleX(${progress(t).toFixed(4)})`;
      if (p.fill.style.transform !== scale) p.fill.style.transform = scale;
    } else {
      p.bar.removeAttribute("aria-valuenow");
      p.fill.style.transform = "";
    }

    p.body.hidden = !t.filesCount; // still counting
    p.current.hidden = !running;
    if (running) {
      const path = t.currentFile || "";
      const name = fileName(path);
      const label = fileLabel(name);
      p.kind.hidden = !name;
      setClass(p.kind, label.className);
      setText(p.kind, label.type);
      setText(p.nameStart, name ? label.start : "Starting");
      setText(p.nameEnd, label.end);
      setText(p.folder, path.slice(0, Math.max(0, path.length - name.length - 1)).replaceAll("/", " / "));
    }
    setText(p.files, running ? `${number(t.filesDone)} of ${number(t.filesCount)}` : number(t.filesCount));
    setText(p.data, running ? `${bytes(t.bytesTransferred)} of ${bytes(t.totalBytes)}` : bytes(t.totalBytes));
    p.speedBox.hidden = !running || allSent;
    setText(p.speed, speed > 0 ? `${bytes(speed)}/s` : "Measuring");

    p.skipping.hidden = !t.skippedCount;
    if (t.skippedCount) {
      setText(p.summary, `${files(t.skippedCount)} couldn't be read and will be left out`);
      fillSkipped(p.skipped, t);
    }
  }

  function fillSkipped(list, t) {
    fillList(list, String(t.skippedCount), () => {
      const rows = t.skipped.map((file) => [`${file.path}: ${file.reason}`]);
      if (t.skippedCount > t.skipped.length) rows.push([`and ${number(t.skippedCount - t.skipped.length)} more`]);
      return rows;
    });
  }

  /** What happened, as one sentence, and the icon that goes with it. */
  function outcome(t) {
    const sending = t.direction === "send";
    const action = sending ? `Sending to ${t.peerName}` : `Receiving from ${t.peerName}`;
    if (t.status === "failed") return [`${action} failed`, "#i-alert"];
    if (t.status === "cancelled") return [`${action} was cancelled`, "#i-stop"];
    // Also the outcome of an offer that nobody answered in time.
    if (t.status === "declined") return [`${t.peerName} didn't accept your files`, "#i-stop"];
    return sending
      ? [`${delivered(t)} sent to ${t.peerName}`, "#i-up"]
      : [`${delivered(t)} received from ${t.peerName}`, "#i-down"];
  }

  function patchRow(node, p, t) {
    const sending = t.direction === "send";
    const done = t.status === "completed";
    const [title, icon] = outcome(t);
    setClass(node, done && t.filesCount && !t.filesDone ? "row" : `row ${t.status}`);
    setAttr(p.icon, "href", icon);
    setText(p.title, title);

    const size = [];
    if (!done && t.filesCount) size.push(files(t.filesCount));
    if (t.filesCount && t.totalBytes) size.push(bytes(t.totalBytes));
    let meta = size.join(", ");
    if (done && meta && t.startedAt) meta += ` in ${duration((t.finishedAt - t.startedAt) / 1000)}`;
    setText(p.meta, meta);
    setText(p.time, when(t.finishedAt));

    let note = "";
    if (t.status === "failed") note = t.error || "The transfer stopped unexpectedly.";
    // Some files may have been impossible to delete.
    if (t.status === "cancelled") note = t.error || `No files were kept on ${sending ? t.peerName : "this laptop"}.`;
    setText(p.note, note);

    // A cancelled transfer deletes its files; a failed one keeps those that arrived.
    const saved = !sending && t.savePath && t.status !== "cancelled";
    p.saved.hidden = !saved;
    if (saved) {
      setText(p.folder, t.savePath.split(/[\\/]/).pop());
      setAttr(p.saved, "title", t.savePath);
    }

    p.details.hidden = !t.skippedCount;
    if (t.skippedCount) {
      setText(p.summary, `${files(t.skippedCount)} left out`);
      fillSkipped(p.skipped, t);
    }
    p.open.hidden = !saved;
    p.retry.hidden = !t.canRetry;
    p.retry.disabled = retrying.has(t.id);
  }

  function renderSettings(local) {
    setText($("settings-download-dir"), local.downloadDir);
    setText($("info-address"), reachableAt(local));
    const others = local.addresses.filter((ip) => !local.directAddress.startsWith(`${ip}:`));
    $("info-others-row").hidden = others.length === 0;
    setText($("info-others"), others.map((ip) => `${ip}:${local.tcpPort}`).join(", "));
    setText($("info-ports"), `TCP ${local.tcpPort}, ${local.discoveryPort ? `UDP ${local.discoveryPort}` : "discovery off"}`);
    setText($("info-version"), local.version);
    const texts = {
      idle: `BeamDrop ${local.version}`,
      checking: "Checking for a new version",
      upToDate: `BeamDrop ${local.version} is the latest version`,
      available: `BeamDrop ${update.version} is available`,
      downloading: `Downloading BeamDrop ${update.version}`,
      installing: `Installing BeamDrop ${update.version}`,
    };
    setText($("settings-update"), update.error || texts[update.status]);
    $("check-update-btn").disabled = ["checking", "downloading", "installing"].includes(update.status);
    $("settings-auto-update").checked = local.checkUpdates;
  }

  // ---------- messages ----------
  function toast(text, kind = "", action = null) {
    const node = document.createElement("div");
    node.className = `toast ${kind}`;
    const span = document.createElement("span");
    span.textContent = plain(text);
    node.append(span);
    if (action) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = action[0];
      button.addEventListener("click", () => { removeToast(node); action[1](); });
      node.append(button);
    }
    const stack = $("toasts");
    stack.append(node);
    while (stack.children.length > 3) removeToast(stack.firstElementChild);
    setTimeout(() => removeToast(node), action || kind ? 8000 : 5000);
  }

  /** A press meant for the message must not reach a button that was below it. */
  function removeToast(node) {
    const toast = node.getBoundingClientRect();
    node.remove();
    unsettle(cardButtons().filter((button) => {
      const { left, right, top, bottom } = button.getBoundingClientRect();
      return left < toast.right && right > toast.left && top < toast.bottom && bottom > toast.top;
    }));
  }

  // ---------- actions ----------
  async function attempt(command, args) {
    try {
      return await call(command, args);
    } catch (error) {
      toast(errorText(error), "error");
      return null;
    }
  }

  const openPath = (path) => attempt("open_path", { path });

  async function pickAndSend(peerId, directory) {
    if (busyPeers.has(peerId)) return;
    busyPeers.add(peerId);
    queueRender();
    try {
      const picked = await tauri.dialog.open({
        title: directory ? "Choose folders to send" : "Choose files to send",
        multiple: true,
        directory,
      });
      const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
      if (paths.length) await attempt("send_files", { peerId, paths });
    } catch (error) {
      toast(`The file picker didn't open. ${errorText(error)}`, "error");
    } finally {
      busyPeers.delete(peerId);
      queueRender();
    }
  }

  async function answer(offerId, acceptIt) {
    if (busyOffers.has(offerId)) return;
    busyOffers.add(offerId);
    queueRender();
    await attempt("respond_offer", { offerId, accept: acceptIt });
    busyOffers.delete(offerId);
    queueRender();
  }

  async function cancel(transferId) {
    if (cancelling.has(transferId)) return;
    cancelling.add(transferId);
    queueRender();
    if (!(await attempt("cancel_transfer", { transferId }))) {
      cancelling.delete(transferId);
      queueRender();
    }
  }

  async function retry(transferId) {
    if (retrying.has(transferId)) return;
    retrying.add(transferId);
    queueRender();
    await attempt("retry_transfer", { transferId });
    retrying.delete(transferId);
    queueRender();
  }

  async function addManual(event) {
    event.preventDefault();
    const input = $("manual-address");
    const error = $("manual-error");
    error.hidden = true;
    try {
      await call("add_manual_peer", { address: input.value.trim() });
      input.value = "";
    } catch (problem) {
      setText(error, errorText(problem));
      error.hidden = false;
      input.focus();
    }
  }

  async function copyAddress() {
    if (!shown) return;
    try {
      await navigator.clipboard.writeText(shown.local.directAddress);
      toast("Direct address copied.");
    } catch (_) {
      toast(`Couldn't copy. The address is ${shown.local.directAddress}`, "error");
    }
  }

  // ---------- settings ----------
  function openSettings(focusName) {
    if (!shown) return;
    $("settings-name").value = shown.local.name;
    $("name-error").hidden = true;
    $("folder-error").hidden = true;
    $("updates-error").hidden = true;
    renderSettings(shown.local);
    if (!$("settings").open) $("settings").showModal();
    if (focusName) $("settings-name").select();
  }

  async function saveName() {
    const error = $("name-error");
    error.hidden = true;
    try {
      const snapshot = await call("update_name", { name: $("settings-name").value });
      $("settings-name").value = snapshot.local.name;
      toast("Laptop name saved.");
    } catch (problem) {
      setText(error, errorText(problem));
      error.hidden = false;
    }
  }

  async function changeFolder() {
    const error = $("folder-error");
    error.hidden = true;
    try {
      const path = await tauri.dialog.open({ title: "Choose where received files are saved", directory: true });
      if (path) await call("set_download_dir", { path });
    } catch (problem) {
      setText(error, errorText(problem));
      error.hidden = false;
      // An offer has this button too, and the dialog would cover a message.
      if (!$("settings").open) toast(errorText(problem), "error");
    }
  }

  /** Settings cover the messages at the bottom, so an error goes next to the control. */
  async function updateSetting(change) {
    const error = $("updates-error");
    error.hidden = true;
    try {
      await change();
    } catch (problem) {
      setText(error, errorText(problem));
      error.hidden = false;
    }
  }

  async function checkUpdate() {
    postponed = null;
    await updateSetting(() => invoke("check_update"));
  }

  async function installUpdate() {
    try {
      await invoke("install_update");
    } catch (error) {
      // The update bar already shows a failed download or installation.
      if (update.error !== errorText(error)) toast(errorText(error), "error");
    }
  }

  // ---------- drag and drop ----------
  function dropTarget(position) {
    const peers = shown ? shown.peers : [];
    if (position) {
      const scale = window.devicePixelRatio || 1;
      const under = document.elementFromPoint(position.x / scale, position.y / scale);
      const card = under && under.closest(".peer");
      if (card) return card.dataset.id;
    }
    return peers.length === 1 ? peers[0].id : null;
  }

  function showDrag(active, target) {
    dragTarget = active ? target : null;
    const peers = shown ? shown.peers : [];
    const peer = peers.find((item) => item.id === target);
    $("drop").hidden = !active;
    setText($("drop-title"), peer
      ? `Drop to send to ${peer.name}`
      : peers.length ? "Drop onto a laptop on the left" : "No laptop nearby to send to");
    queueRender();
  }

  function setupDragAndDrop() {
    if (!tauri.webview) return;
    tauri.webview.getCurrentWebview().onDragDropEvent(({ payload }) => {
      if (payload.type === "enter" || payload.type === "over") {
        showDrag(true, dropTarget(payload.position));
      } else if (payload.type === "drop") {
        const peerId = dropTarget(payload.position);
        showDrag(false);
        if (peerId && payload.paths.length) attempt("send_files", { peerId, paths: payload.paths });
        else if (!peerId) {
          toast(shown && shown.peers.length
            ? "Drop files onto a laptop on the left to choose who gets them."
            : "There is no device nearby to send to. Open BeamDrop on the other device first.");
        }
      } else {
        showDrag(false);
      }
    });
  }

  // ---------- start ----------
  const ACTIONS = {
    "send-files": (id) => pickAndSend(id, false),
    "send-folder": (id) => pickAndSend(id, true),
    "remove-peer": (id) => attempt("remove_manual_peer", { peerId: id }),
    "accept-offer": (id) => answer(id, true),
    "decline-offer": (id) => answer(id, false),
    "change-folder": () => changeFolder(),
    "cancel-transfer": cancel,
    "retry-transfer": retry,
    "dismiss-transfer": (id) => attempt("dismiss_transfer", { transferId: id }),
    "open-folder": (id) => {
      const transfer = shown.transfers.find((t) => t.id === id);
      if (transfer) openPath(transfer.savePath);
    },
  };

  function wire() {
    document.addEventListener("focusin", (event) => {
      focused = event.target;
      focusRing = focused.matches(":focus-visible");
    });
    // Whoever leaves a button with the mouse or Tab doesn't want to be brought back.
    document.addEventListener("pointerdown", () => { focused = null; });
    document.addEventListener("keydown", (event) => { if (event.key === "Tab") focused = null; });
    document.addEventListener("pointerdown", judgePress);
    document.addEventListener("click", (event) => {
      const button = event.target.closest("[data-action]");
      if (event.detail && tooSoon) return; // a click by keyboard has no detail
      if (button && !button.disabled) ACTIONS[button.dataset.action](button.closest("[data-id]").dataset.id);
    });
    document.addEventListener("contextmenu", (event) => {
      if (!event.target.closest("input")) event.preventDefault();
    });
    $("manual-form").addEventListener("submit", addManual);
    $("manual-address").addEventListener("input", () => { $("manual-error").hidden = true; });
    $("copy-address-btn").addEventListener("click", copyAddress);
    $("edit-name-btn").addEventListener("click", () => openSettings(true));
    $("settings-btn").addEventListener("click", () => openSettings(false));
    $("close-settings-btn").addEventListener("click", () => $("settings").close());
    $("settings").addEventListener("mousedown", (event) => {
      if (event.target === $("settings")) $("settings").close();
    });
    $("settings").addEventListener("close", () => unsettle(cardButtons()));
    $("save-name-btn").addEventListener("click", saveName);
    $("settings-name").addEventListener("keydown", (event) => { if (event.key === "Enter") saveName(); });
    $("change-folder-btn").addEventListener("click", changeFolder);
    $("check-update-btn").addEventListener("click", checkUpdate);
    $("update-install-btn").addEventListener("click", installUpdate);
    $("update-later-btn").addEventListener("click", () => { postponed = update.version; queueRender(); });
    $("settings-auto-update").addEventListener("change", async (event) => {
      await updateSetting(() => call("set_check_updates", { enabled: event.target.checked }));
      queueRender();
    });
    $("clear-finished-btn").addEventListener("click", () => attempt("clear_finished"));
    // Finished rows get their date once the day is over, even if nothing else happens.
    setInterval(queueRender, 60 * 1000);
  }

  /** Part the splash once the app behind it is ready, but never mid-entrance. */
  async function endSplash() {
    const splash = $("splash");
    const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    await wait(Math.max(0, SPLASH_MS - performance.now()));
    document.querySelector(".shell").inert = false;
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
      splash.classList.add("leaving");
      await wait(SPLASH_LEAVE_MS);
    }
    splash.remove();
    // The window opened in the splash's blue, which would show at the edges when resizing.
    if (!invoke) return;
    await Promise.allSettled([
      tauri.window.getCurrentWindow().setBackgroundColor("#ffffff"),
      tauri.webview.getCurrentWebview().setBackgroundColor("#ffffff"),
    ]);
  }

  async function boot() {
    document.querySelector(".shell").inert = true; // keeps Tab out while covered
    wire();
    try {
      await connect();
    } finally {
      endSplash();
    }
  }

  async function connect() {
    if (!invoke) {
      showBanner("BeamDrop is running outside its desktop window, so transfers are unavailable.");
      return;
    }
    // Listen first, then ask for the current state: whichever arrives last wins
    // by revision, so nothing that happens in between is lost.
    await tauri.event.listen("beamdrop-state", (event) => accept(event.payload));
    await tauri.event.listen("beamdrop-update", (event) => acceptUpdate(event.payload));
    invoke("get_update").then(acceptUpdate, () => {});
    for (let tries = 0; ; tries += 1) {
      try {
        await call("get_snapshot");
        break;
      } catch (error) {
        if (tries === 20) {
          showBanner(`BeamDrop didn't start properly. Close it and open it again. ${errorText(error)}`);
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
    }
    setupDragAndDrop();
  }

  boot();
})();
