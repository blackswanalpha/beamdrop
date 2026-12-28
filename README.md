# BeamDrop

Send files and whole folders straight from one laptop to another over Wi-Fi. No account, no cloud, no USB drive.

Open BeamDrop on both laptops, pick the other one from the list and send. It is made for moving a lot of documents at once: thousands of files go in one transfer, and one locked file doesn't stop the rest.

![BeamDrop sending 3,184 files to another laptop](docs/screenshot.jpg)

[Install](#install-beamdrop-on-another-laptop) | [Use](#how-to-use-it) | [Troubleshooting](#troubleshooting) | [Build](#build-from-source) | [How it works](EXPLANATION.md)

## Features

- **Desktop app built with Tauri v2** (Rust backend + web UI), lightweight native window on Windows, macOS and Linux.
- **End-to-end encrypted** transfer channel: Noise XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) with automatic key pinning to the key a laptop advertises on the LAN.
- **Integrity checked**: every file is verified with a BLAKE3 checksum before the transfer is reported as complete.
- **Folders, nested folders and empty folders** are preserved; empty files work too.
- **Accept or decline** on the receiving laptop before anything is written to disk.
- **Built for bulk**: up to 200,000 files per transfer. A file that is locked or disappears is left out and listed, and the rest still arrive.
- **Cancel at any time** from either side; the receiver deletes everything from that transfer.
- **Notifications**: when BeamDrop is in the background, Windows tells you that someone wants to send files, and when they have arrived.
- **Updates itself**: new versions are offered inside the app. They are signed, and nothing is installed until you agree.
- **Works when discovery doesn't**: copy the direct address (`IP:port`) from one laptop into the other.

---

## Install BeamDrop on another laptop

1. Download `BeamDrop_<version>_x64-setup.exe` from the [latest release](https://github.com/blackswanalpha/beamdrop/releases/latest) on the other Windows laptop.
2. Double-click it. The installer is per-user and does not need administrator rights.
3. Windows SmartScreen may warn that the installer is from an unknown publisher because it is not code-signed. Choose **More info → Run anyway**.
4. Start **BeamDrop** from the Start menu (or the desktop shortcut the installer offers).
5. On first launch, Windows Firewall may ask whether BeamDrop can communicate on networks. Allow it. If the Wi-Fi is set to **Public** in Windows, tick public networks too, otherwise the other laptop can't reach this one.
6. Install the same version on the first laptop too. Version 1.1 cannot exchange files with 1.0.

Requirements: 64-bit Windows 10 or 11 with the Microsoft Edge WebView2 Runtime (preinstalled on Windows 11 and current Windows 10; the installer adds it if missing).

---

## How to use it

1. **Open BeamDrop on both laptops** connected to the same Wi-Fi.
2. Within a couple of seconds each laptop shows the other in **Nearby laptops**.
3. On the sending laptop, click **Send files** or **Folder** on the other laptop's card, or **drag files and folders** onto it. With only one laptop nearby you can drop anywhere in the window.
4. The receiving laptop shows what is being offered. Click **Accept** or **Decline**.
5. The transfer card shows progress, files done, speed and time left. Both sides show **Completed** when every file has been received and its checksum matched. Files that couldn't be read are listed with the reason.
6. On the receiver, **Open folder** opens the folder where the files were saved.

Received files go into one folder per sending laptop inside your download folder:

```
Downloads\BeamDrop\<Sender name>\
```

Nothing is overwritten: if a file or folder with the same name is already there, the new one becomes `name (2)`, `name (3)`, ... Laptops with the same name share a folder. Files keep their modified dates. Change the download folder and the laptop name in **Settings**.

### If the other laptop doesn't appear

- Wait a few seconds, and make sure both are on the **same Wi-Fi network / subnet** (not a guest network or a network with client isolation).
- Check that the firewall allows BeamDrop on the type of network you are using (see step 5 above).
- Use the **direct address** shown under the laptop's name, such as `192.168.1.42:47421`. Copy it from the **receiving** laptop and enter it at the bottom left of the sending laptop. The port is always 47421 unless another program already uses it.

### Notifications

Windows shows a notification when BeamDrop is not the window in front and

- another laptop wants to send you files. Click it to open BeamDrop, then accept or decline.
- files have arrived. **Open folder** opens them.
- receiving files failed.

To turn them off, use **Windows Settings → System → Notifications → BeamDrop**.

### Updating

BeamDrop looks for a new version shortly after it starts and every 6 hours. When there is one, a bar at the top offers **Update and restart**. It waits while files are being sent or received. You can check yourself, or turn the automatic check off, in **Settings → Updates**.

Versions before 1.2.0 don't have this feature. Install 1.2.0 or newer once by hand.

### Cancelling

- Cancel on either side while an offer is waiting or a transfer is running.
- Cancelling deletes everything received in that transfer.
- If a transfer fails, for example because the Wi-Fi dropped, files that already arrived and passed their checksum are kept. **Send again** on the sending laptop sends the whole selection again; it is saved next to what already arrived, with numbered names where they clash.
- Closing BeamDrop during a transfer asks for confirmation first, and Windows is kept awake until transfers finish.

---

## Privacy and security

- Files travel **directly over your local network** between the two laptops. Nothing is uploaded anywhere.
- The only thing BeamDrop uses the internet for is updates: it asks GitHub for the latest version number, and downloads that version if you agree. GitHub sees your IP address, as with any download. You can turn the check off in Settings.
- An update is installed only if it was signed with BeamDrop's private key, and only if it is newer than the installed version.
- Each TCP connection starts with a **Noise XX handshake** (`Noise_XX_25519_ChaChaPoly_BLAKE2s`):
  - X25519 key agreement, ChaCha20-Poly1305 authenticated encryption, BLAKE2s hashing.
  - Both sides authenticate with an ephemeral per-launch static key.
  - When a laptop was found via LAN discovery, the sender pins the receiver's static key to the exact key the receiver advertised, so a different machine cannot impersonate it between discovery and connecting.
  - For manually entered direct addresses there is no advertised key to pin; the channel is still encrypted, but the first connection is not pinned to a known identity (standard trust-on-first-use limitation).
- Received data is validated before disk access:
  - Relative paths only. Absolute paths, `..`, drive letters, backslashes, alternate data streams (`file:stream`), control characters, characters Windows cannot store and reserved device names (`CON`, `NUL`, `COM1`, ...) are rejected.
  - Duplicate or conflicting names (compared case-insensitively, as on Windows) are rejected.
  - Size totals must match the manifest; each file's byte count and BLAKE3 checksum are verified.
  - Unanswered offers expire after 3 minutes; at most 16 offers can wait at once.
- Files are written into a brand-new per-transfer folder using hidden temporary `.part` files and only moved to their final names after their checksum matches. A `.part` file can never collide with a real file in the transfer.

---

## Limits

- Windows/macOS/Linux desktop (the installer in this folder targets 64-bit Windows).
- IPv4 LAN connections. Direct addresses must be `IP:port`.
- Per transfer: up to 200,000 files, 50,000 folders, 16 TB total, 1,000 characters per relative path, 64 MB manifest.
- File names must be representable as UTF-8 and valid on Windows, macOS and Linux so a transfer works between any two platforms. Symlinks inside selected folders are skipped (the symlink itself is not followed) to avoid loops and sending files from outside the chosen folder.
- Huge numbers of tiny files are limited by round-trip latency only at the start and end of a transfer; files stream back-to-back over one connection.

---

## Troubleshooting

| Symptom | What to try |
| --- | --- |
| Other laptop never appears | Same Wi-Fi/subnet? Firewall allows BeamDrop on Private networks? Try the direct address. |
| "Connection refused" / "Timed out connecting" | The other laptop closed BeamDrop, changed Wi-Fi, or its direct address/port changed after a restart. Re-copy the direct address or wait for discovery. |
| "Refused the connection" on a direct address | Check that BeamDrop is open on the receiver and re-copy its address. |
| Some files were left out | They were open in another program, deleted or changed during the transfer. Open the list on the finished transfer, close the program using them, and send them again. |
| Transfer stops with "checksum mismatch" | The file changed on disk during sending or the connection was tampered with. Try again. |
| "Couldn't create the download folder" / "Couldn't write ... to disk" | Pick another download folder in Settings, or free up disk space. |
| Receiver shows Failed with "different version of BeamDrop" | Both laptops need the same BeamDrop version. |
| Laptop name or download folder looks wrong | Settings (gear icon) → edit name / Change folder. Settings are stored in `%APPDATA%\BeamDrop\settings.json`. |
| Automatic discovery warning banner | UDP port 47420 is already in use by another program. Direct addresses still work. |

A VPN, a "guest" Wi-Fi network, or a Wi-Fi extender that puts the two laptops on different subnets can block direct connections; turn off the VPN or use the same SSID/subnet.

---

## Build from source

Requirements:

- [Node.js](https://nodejs.org/) 20 or newer (npm).
- [Rust](https://rustup.rs/) stable with a C toolchain for your target:
  - Windows: **Visual Studio Build Tools** with the "Desktop development with C++" workload (MSVC toolchain, `rustup default stable-msvc`), **or** an `x86_64-pc-windows-gnu` Rust toolchain plus MinGW-w64 `gcc`, `dlltool` and `windres` on `PATH` (for example [w64devkit](https://github.com/skeeto/w64devkit)).
  - macOS: Xcode Command Line Tools. Linux: `build-essential`, `pkg-config`, `libwebkit2gtk-4.1-dev` and related Tauri Linux prerequisites.
- On Windows, the Tauri CLI downloads NSIS automatically the first time you build the installer.

```powershell
cd BeamDrop
npm install
npm run dev      # run the app in development mode
npm run build    # build the release app and the NSIS installer
```

Build output:

- `src-tauri\target\release\beamdrop.exe` — the app itself. It needs `WebView2Loader.dll` beside it, so share the installer rather than this file.
- `src-tauri\target\release\bundle\nsis\BeamDrop_<version>_x64-setup.exe` — the installer to copy to other laptops.

`npm run release` (below) collects its installers in `build\` instead. Git ignores that folder.

### Publish an update

Installed copies read `latest.json` from the newest GitHub release and check the installer against the public key in `tauri.conf.json`.

1. Once: `npm run release:key` creates the signing key in `%USERPROFILE%\.tauri\beamdrop.key` and puts the public key in `tauri.conf.json`. Commit that file. Back up the private key and its password: without them, installed copies can't be updated any more.
2. Set the new version in `package.json`, `src-tauri/Cargo.toml` and `src-tauri/tauri.conf.json`.
3. `npm run release` builds and signs the installer and puts it in `build\` with its signature and `latest.json`.
4. Attach the installer and `latest.json` to a GitHub release tagged `v<version>` and mark it as the latest release.

Run the Rust test suite (protocol, crypto, manifest scanning and real two-engine transfers over loopback):

```powershell
cd src-tauri
cargo test
```

### Project structure

```
BeamDrop/
├─ ui/                          Vanilla HTML/CSS/JS frontend (no build step)
│  ├─ index.html
│  ├─ styles.css
│  └─ app.js
├─ src-tauri/                   Rust backend and Tauri configuration
│  ├─ src/
│  │  ├─ main.rs                Windows entry point
│  │  ├─ lib.rs                 Tauri commands and app setup
│  │  ├─ config.rs              Persistent settings (name, download folder, update checks)
│  │  ├─ protocol.rs            Wire types, limits and path/manifest validation
│  │  ├─ crypto.rs              Noise XX secure channel over TCP
│  │  ├─ discovery.rs           UDP LAN announcement encoding/validation
│  │  ├─ platform.rs            Free disk space, local time, keep-awake
│  │  ├─ notify.rs              Notifications for incoming files
│  │  ├─ updater.rs             Finding and installing new versions
│  │  └─ engine/
│  │     ├─ mod.rs              Engine state, snapshot, commands, discovery loops
│  │     ├─ wire.rs             Encrypted frame helpers and friendly errors
│  │     ├─ sender.rs           Manifest scanning and outgoing transfers
│  │     └─ receiver.rs         Offer approval, file reception, verification
│  ├─ tests/transfer.rs         End-to-end engine tests over loopback
│  ├─ tests/bulk.rs             Mass transfers, lost connections, parallel and cancel races
│  ├─ capabilities/default.json Tauri permissions
│  ├─ tauri.conf.json           Window, CSP and NSIS bundle configuration
│  └─ Cargo.toml
├─ build/                       Installers of every version (not in Git)
├─ scripts/release.mjs          Signing key, signed installer and latest.json
├─ docs/screenshot.jpg          Picture used in this README
├─ LICENSE                      MIT license
├─ EXPLANATION.md               How BeamDrop works and why
├─ app-icon.svg                 Source icon
└─ package.json                 Tauri CLI scripts
```

[EXPLANATION.md](EXPLANATION.md) describes the design: discovery, the transfer steps, failure handling and security.

## License

[MIT](LICENSE)
