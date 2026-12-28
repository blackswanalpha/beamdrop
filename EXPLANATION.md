# How BeamDrop works

This explains the design behind BeamDrop: what happens between pressing **Send files** and the other laptop showing **Completed**, and why it is built that way. For installing and using the app, see the [README](README.md).

## The idea

Two laptops on the same Wi-Fi can already reach each other. Sending documents through email, a cloud drive or a USB stick takes a detour around that. BeamDrop opens one encrypted connection straight from the sending laptop to the receiving one and streams the files over it. No server is involved, so there is no account, no upload limit and no copy left with anyone else.

## The parts

| Part | Where | Job |
| --- | --- | --- |
| Window | `ui/` | Shows the current state and sends commands. Holds no transfer logic. |
| App shell | `src-tauri/src/lib.rs` | Connects the window to the engine, allows one running copy, asks before quitting mid-transfer. |
| Engine | `src-tauri/src/engine/` | Owns laptops, offers and transfers. Does not depend on the window, so tests can run two engines against each other. |
| Protocol | `src-tauri/src/protocol.rs` | Message types, limits, and validation of everything received. |
| Secure channel | `src-tauri/src/crypto.rs` | Encryption over TCP. |
| Discovery | `src-tauri/src/discovery.rs` | Finds other laptops over UDP. |
| Notifications | `src-tauri/src/notify.rs` | Tells you about incoming files while the window is in the background. |
| Updates | `src-tauri/src/updater.rs` | Finds, verifies and installs new versions. |
| Platform | `src-tauri/src/platform.rs` | Free disk space, local time, keeping Windows awake. |

## One transfer, step by step

### 1. Finding the other laptop

Every copy of BeamDrop broadcasts a small message on UDP port 47420 every 2 seconds with its name, transfer port and public key. A laptop that stays silent for 16 seconds is removed from the list. That allows for several lost broadcasts in a row, which is common when Wi-Fi is busy carrying a large transfer.

Some networks block broadcasts. Entering the other laptop's address by hand skips this step.

### 2. Reading the selection

The sender walks the chosen files and folders and builds a manifest: the relative path, size and modified date of each file, plus the folders, including empty ones. An item that can't be read is recorded with a reason and skipped, so one bad file does not stop thousands of good ones.

### 3. Connecting

The sender connects over TCP, normally to port 47421, and both sides perform a Noise XX handshake. If the laptop was found by discovery, its key must match the one it advertised.

### 4. Asking

The manifest is sent first. The receiver checks every path and total before showing the offer. Nothing is written to disk until someone presses **Accept**. The receiver then opens the folder for that sender, creating it the first time, and checks that the disk has enough free space before the sender is told to start.

### 5. Streaming

All files go over the same connection, one after another, with no round trip per file. This matters most for documents, because thousands of small files would otherwise spend their time waiting for replies.

On the sender, a separate thread reads ahead from disk and computes checksums while the network is busy, so neither waits for the other. If the disk is slow, the sender sends small keep-alive messages so the receiver knows the connection is still good.

A file that is locked, deleted or changed at this point is marked as skipped, and the stream moves on.

### 6. Checking

The receiver writes each file under a temporary `.part` name. Only when its size and BLAKE3 checksum match does the file get its real name. A file with its real name is therefore always complete.

### 7. Finishing

The receiver confirms, and both sides show **Completed** with any skipped files listed.

## When something goes wrong

| What happens | Result |
| --- | --- |
| A file can't be read | It is skipped and listed. Everything else arrives. |
| The connection drops | Files already checked are kept. **Send again** resends the whole selection, with numbered names where they clash. |
| Either side cancels | Everything from that transfer is deleted on the receiver. |
| Not enough disk space | The transfer is refused before any data is sent. |
| Antivirus briefly locks a new file | Renaming it is retried. |

A cancel and a failure are treated differently on purpose. Cancelling means the files aren't wanted. A dropped connection doesn't, so throwing away files that already arrived intact would only cost time.

## Keeping the window steady

During a transfer the state changes many times a second. An earlier version rebuilt the page on each change, which made it flicker and could swallow a click on **Cancel**. An old reply could also arrive after a newer update and briefly show the past. Four rules prevent this:

1. **Every snapshot has a revision number.** The engine raises it each time, and the window ignores any snapshot that is not newer than the one on screen.
2. **One drawing per frame.** Updates that arrive faster than the screen refreshes are merged.
3. **Elements are updated in place.** Each laptop, offer and transfer keeps the same element from start to finish, so buttons stay clickable and animations continue.
4. **Accepting is a single step.** The offer becomes a transfer under one lock, so no snapshot shows both or neither.

## Updating itself

The app reads a small file, `latest.json`, from the newest GitHub release. If that names a newer version, the window offers it. After you agree, BeamDrop downloads the installer, checks its signature, starts it and closes. The installer opens the new version.

- **The signature decides, not the download location.** The installer must be signed with the private key that belongs to the public key inside the app. The version number is part of the signature, so an old release can't be passed off as a new one.
- **It waits for transfers.** BeamDrop won't start an update while files are moving or an offer is waiting. It checks before the download and again right before the installer starts.
- **Being offline is normal.** An automatic check that fails says nothing. One you started yourself tells you why.

## Security

- Traffic is encrypted with ChaCha20-Poly1305 after an X25519 key exchange (`Noise_XX_25519_ChaChaPoly_BLAKE2s`).
- Received paths are treated as hostile. Absolute paths, `..`, drive letters, alternate data streams and reserved Windows names are rejected before anything is written.
- A received file or folder never replaces an existing one. If its name is taken, it gets a number.

What it does not protect against:

- Discovery messages are not signed. Key pinning proves that you connected to the laptop that made the announcement, not who owns it. Check the name before you accept.
- An address entered by hand has no advertised key to compare with, so that connection is encrypted but the other laptop's identity is not verified.
- The Windows installer is not code-signed, so SmartScreen shows a warning.

## How it is tested

`cargo test` runs real transfers between two engines on one computer. They cover more than 3,000 documents with locked, vanishing and changing files, a connection cut in the middle, ten transfers in both directions at once, and repeated cancels from both sides.

These tests use the computer's own loopback network. They do not measure Wi-Fi speed or reproduce the behaviour of a particular router or firewall.

## Known limits

- Both laptops need the same protocol version. Version 1.1 cannot exchange files with 1.0.
- An interrupted transfer is sent again from the beginning rather than resumed.
- Laptops must be able to reach each other over IPv4 on the local network. Guest Wi-Fi often prevents this.
