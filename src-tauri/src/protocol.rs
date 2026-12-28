//! Wire protocol types, constants, and untrusted-input validation.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use uuid::Uuid;

/// Bump when the encrypted post-handshake protocol changes incompatibly.
/// Version 2 added FILE_SKIP and PING frames and file modification times.
pub const PROTOCOL_VERSION: u16 = 2;

/// Fixed UDP port used for LAN discovery.
pub const DISCOVERY_PORT: u16 = 47420;
/// Preferred TCP port for transfers. Keeping it fixed means a direct address
/// still works after a restart. Another free port is used if it is taken.
pub const TRANSFER_PORT: u16 = 47421;
pub const DISCOVERY_MAGIC: &str = "beamdrop";
pub const DISCOVERY_PROTOCOL: u8 = 1;

/// Hard limits applied to every incoming offer.
pub const MAX_FILES: usize = 200_000;
pub const MAX_DIRS: usize = 50_000;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
/// Longest relative path, in characters.
pub const MAX_REL_PATH_LEN: usize = 1_000;
/// Longest single file or folder name, in UTF-16 units (the NTFS limit).
pub const MAX_COMPONENT_CHARS: usize = 255;
pub const MAX_SENDER_NAME_CHARS: usize = 64;
/// Longest file extension that is kept when a name is shortened, in bytes.
pub const MAX_EXTENSION_LEN: usize = 32;
pub const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024; // 16 TiB

/// Plaintext bytes per encrypted data frame. Noise adds a 16-byte tag and the
/// frame prefix adds one type byte, staying well under Noise's 65,535-byte limit.
pub const DATA_CHUNK_SIZE: usize = 59_000;
pub const OFFER_CHUNK_SIZE: usize = 59_000;

// Encrypted frame types (first plaintext byte after the Noise handshake).
pub const FRAME_OFFER_CHUNK: u8 = 0x00;
pub const FRAME_DECISION: u8 = 0x01;
pub const FRAME_DATA: u8 = 0x02;
pub const FRAME_FILE_END: u8 = 0x03;
pub const FRAME_COMPLETE: u8 = 0x04;
pub const FRAME_ACK: u8 = 0x05;
pub const FRAME_CANCEL: u8 = 0x06;
pub const FRAME_ERROR: u8 = 0x07;
pub const FRAME_SERVER_HELLO: u8 = 0x08;
/// The current file could not be read; the payload says why. Replaces FILE_END.
pub const FRAME_FILE_SKIP: u8 = 0x09;
/// Sent while the sender waits for a slow disk, so the receiver doesn't give up.
pub const FRAME_PING: u8 = 0x0A;

/// UDP discovery announcement. Kept deliberately small (< 512 bytes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Announce {
    pub magic: String,
    pub v: u8,
    pub id: String,
    pub name: String,
    pub port: u16,
    pub public_key: String,
    pub platform: String,
}

/// A file in an offer. `path` is always a forward-slash-separated relative path.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    /// Last modification time in milliseconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offer {
    pub version: u16,
    pub transfer_id: String,
    pub sender_name: String,
    pub files: Vec<FileEntry>,
    #[serde(default)]
    pub dirs: Vec<String>,
    pub total_bytes: u64,
    /// Items the sender had to leave out, so that both sides can list them.
    /// Older versions ignore these two fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedEntry>,
    /// The list above ends after a while. This counts all of them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_count: usize,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Decision {
    pub accepted: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerHello {
    pub version: u16,
    pub name: String,
    pub platform: String,
}

/// Final confirmation sent by the receiver after every file arrived, matched
/// its checksum, and was moved into place.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ack {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ValidatedFile {
    pub rel: PathBuf,
    pub size: u64,
    pub modified: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ValidatedOffer {
    pub files: Vec<ValidatedFile>,
    pub dirs: Vec<PathBuf>,
    pub total_bytes: u64,
}

/// Characters that change how the text around them is shown without being
/// visible themselves. They could make one name look like another.
fn is_deceptive(ch: char) -> bool {
    matches!(ch, '\u{061C}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// A name on one line, without control characters, hidden characters or
/// repeated spaces. Empty if nothing visible is left.
pub fn clean_name(raw: &str) -> String {
    let visible: String = raw
        .chars()
        .filter(|ch| !is_deceptive(*ch))
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    visible.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Normalize a user-facing device name (used for local settings and remote offers).
pub fn normalize_device_name(raw: &str) -> Result<String, String> {
    let name = clean_name(raw);
    if name.is_empty() {
        return Err("Enter a name for this device.".to_string());
    }
    if name.chars().count() > 32 {
        return Err("Keep the device name to 32 characters or fewer.".to_string());
    }
    Ok(name)
}

/// Validate a relative transfer path and convert it into a safe `PathBuf`.
///
/// This is a security boundary: every component must be a normal filename that is
/// valid on Windows, macOS, and Linux. Absolute paths, drive prefixes, `..`, NULs,
/// alternate data streams, and Windows reserved device names are rejected.
pub fn validate_rel_path(path: &str) -> Result<PathBuf, String> {
    if path.is_empty() {
        return Err("A file path is empty.".to_string());
    }
    if path.chars().count() > MAX_REL_PATH_LEN {
        return Err(format!(
            "A file path is longer than {MAX_REL_PATH_LEN} characters."
        ));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') || path.contains('\0') {
        return Err(format!("Unsafe file path in transfer: {path}"));
    }

    let mut result = PathBuf::new();
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!("Unsafe file path in transfer: {path}"));
        }
        if component.encode_utf16().count() > MAX_COMPONENT_CHARS {
            return Err("A file name in this transfer is too long.".to_string());
        }
        if component.ends_with(' ') || component.ends_with('.') {
            return Err(format!(
                "A file or folder name ends with a space or period, which is not safe on Windows: {component}"
            ));
        }
        if component
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return Err(format!(
                "A file or folder name contains a character that is not allowed: {component}"
            ));
        }
        if is_windows_reserved(component) {
            return Err(format!(
                "A file or folder uses a reserved Windows device name: {component}"
            ));
        }
        result.push(component);
    }

    if result.as_os_str().is_empty() {
        return Err("A file path is empty.".to_string());
    }
    Ok(result)
}

fn is_windows_reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Fully validate a remote offer before showing it to the user or touching disk.
pub fn validate_offer(offer: &Offer) -> Result<ValidatedOffer, String> {
    if offer.version != PROTOCOL_VERSION {
        return Err("The sender uses an incompatible version of BeamDrop.".to_string());
    }
    if Uuid::parse_str(&offer.transfer_id).is_err() {
        return Err("The transfer ID is invalid.".to_string());
    }
    normalize_device_name(&offer.sender_name)
        .map_err(|_| "The sender name in this offer is invalid.".to_string())?;

    if offer.files.len() > MAX_FILES {
        return Err(format!(
            "This transfer has too many files (the limit is {MAX_FILES})."
        ));
    }
    // Folders are also created for files whose folder isn't listed.
    let mut folders: HashSet<&str> = HashSet::new();
    let listed = offer.dirs.iter().map(String::as_str);
    let parents = offer.files.iter().filter_map(|file| Some(file.path.rsplit_once('/')?.0));
    for path in listed.chain(parents) {
        let mut folder = Some(path);
        while let Some(path) = folder.filter(|path| folders.insert(path)) {
            folder = path.rsplit_once('/').map(|(parent, _)| parent);
        }
        if folders.len() > MAX_DIRS {
            return Err(format!(
                "This transfer has too many folders (the limit is {MAX_DIRS})."
            ));
        }
    }
    if offer.files.is_empty() && offer.dirs.is_empty() {
        return Err("This transfer is empty.".to_string());
    }

    // Pass 1: validate every path and reject case-insensitive duplicates.
    let mut file_paths: Vec<(String, PathBuf)> = Vec::with_capacity(offer.files.len());
    let mut file_keys: HashSet<String> = HashSet::with_capacity(offer.files.len());
    for file in &offer.files {
        let rel = validate_rel_path(&file.path)?;
        let key = file.path.to_lowercase();
        if !file_keys.insert(key.clone()) {
            return Err(format!(
                "This transfer contains two files with the same name: {}",
                file.path
            ));
        }
        file_paths.push((key, rel));
    }

    // A file cannot also be a parent folder of another file.
    for (key, _) in &file_paths {
        if let Some(prefix) = first_ancestor_in(key, &file_keys) {
            return Err(format!(
                "File and folder names conflict in this transfer: {prefix}"
            ));
        }
    }

    let mut dir_paths: Vec<PathBuf> = Vec::with_capacity(offer.dirs.len());
    let mut dir_keys: HashSet<String> = HashSet::with_capacity(offer.dirs.len());
    for dir in &offer.dirs {
        let rel = validate_rel_path(dir)?;
        let key = dir.to_lowercase();
        if !dir_keys.insert(key.clone()) {
            return Err(format!(
                "This transfer lists the same folder twice: {dir}"
            ));
        }
        if file_keys.contains(&key) {
            return Err(format!(
                "File and folder names conflict in this transfer: {dir}"
            ));
        }
        if let Some(prefix) = first_ancestor_in(&key, &file_keys) {
            return Err(format!(
                "File and folder names conflict in this transfer: {prefix}"
            ));
        }
        dir_paths.push(rel);
    }

    let mut total: u64 = 0;
    let mut files = Vec::with_capacity(offer.files.len());
    for (file, (_, rel)) in offer.files.iter().zip(file_paths.into_iter()) {
        total = total
            .checked_add(file.size)
            .ok_or_else(|| "The transfer size is too large.".to_string())?;
        if total > MAX_TOTAL_BYTES {
            return Err("This transfer is larger than BeamDrop's 16 TB limit.".to_string());
        }
        files.push(ValidatedFile {
            rel,
            size: file.size,
            modified: file.modified,
        });
    }
    if total != offer.total_bytes {
        return Err("The transfer size does not match its file list.".to_string());
    }

    // Create shallower folders first.
    dir_paths.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });

    Ok(ValidatedOffer {
        files,
        dirs: dir_paths,
        total_bytes: total,
    })
}

/// Return the first proper ancestor of a lowercase `/`-separated path that is in `set`.
fn first_ancestor_in<'a>(key: &'a str, set: &HashSet<String>) -> Option<&'a str> {
    let mut search_end = key.len();
    while let Some(pos) = key[..search_end].rfind('/') {
        let prefix = &key[..pos];
        if set.contains(prefix) {
            return Some(prefix);
        }
        search_end = pos;
    }
    None
}

/// Validate that a path looks like `ip:port` and return it as a socket address.
pub fn parse_direct_address(raw: &str) -> Result<std::net::SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Enter the other device's direct address, for example 192.168.1.42:51234."
                .to_string(),
        );
    }
    let addr = trimmed.parse::<std::net::SocketAddr>().map_err(|_| {
        if trimmed.parse::<std::net::IpAddr>().is_ok() {
            "Add the port shown in the other device's Direct address, for example 192.168.1.42:51234."
                .to_string()
        } else {
            "That doesn't look like a direct address. Use the IP:port shown at the top of the other device's BeamDrop window."
                .to_string()
        }
    })?;
    match addr {
        std::net::SocketAddr::V4(v4) => {
            if v4.port() == 0 {
                return Err("The port cannot be 0. Copy the full direct address from the other device.".to_string());
            }
            if v4.ip().is_unspecified() || v4.ip().is_broadcast() || v4.ip().is_multicast() {
                return Err("Use the other device's own IP address, not a broadcast or placeholder address.".to_string());
            }
            Ok(addr)
        }
        std::net::SocketAddr::V6(_) => {
            Err("Direct connections currently support IPv4 addresses only (for example 192.168.1.42:51234).".to_string())
        }
    }
}

/// "name (2).ext" for a name that is already taken, shortened if necessary so it
/// stays a valid file name.
pub fn numbered_name(name: &str, is_dir: bool, number: u32) -> String {
    let (stem, ext) = match name.rfind('.') {
        // What follows the first dot of a long sentence isn't an extension.
        Some(dot) if !is_dir && dot > 0 && name.len() - dot <= MAX_EXTENSION_LEN => name.split_at(dot),
        _ => (name, ""),
    };
    let mut stem = stem.to_string();
    loop {
        let candidate = format!("{stem} ({number}){ext}");
        if candidate.encode_utf16().count() <= MAX_COMPONENT_CHARS || stem.pop().is_none() {
            return candidate;
        }
    }
}

/// Make a safe single path component for the folder of a sending laptop.
pub fn sanitize_folder_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.').trim();
    let limited: String = trimmed.chars().take(28).collect();
    let candidate = limited.trim().to_string();
    if candidate.is_empty() || is_windows_reserved(&candidate) {
        "Device".to_string()
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer_with(files: &[(&str, u64)], dirs: &[&str]) -> Offer {
        let files: Vec<FileEntry> = files
            .iter()
            .map(|(path, size)| FileEntry {
                path: (*path).to_string(),
                size: *size,
                modified: None,
            })
            .collect();
        Offer {
            version: PROTOCOL_VERSION,
            transfer_id: Uuid::new_v4().to_string(),
            sender_name: "Test Laptop".into(),
            total_bytes: files.iter().map(|f| f.size).sum(),
            files,
            dirs: dirs.iter().map(|d| (*d).to_string()).collect(),
            skipped: Vec::new(),
            skipped_count: 0,
        }
    }

    #[test]
    fn rejects_path_traversal_and_absolute_paths() {
        for bad in [
            "../secret.txt",
            "a/../../secret.txt",
            "/etc/passwd",
            "C:/Windows/system.ini",
            "a\\b.txt",
            "a//b.txt",
            "a/./b.txt",
            "a/b/",
            "file.txt:stream",
            "CON.txt",
            "nul",
            "trailing.",
            "trailing ",
            "bad<name>.txt",
            "a/\u{0000}b",
        ] {
            assert!(validate_rel_path(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn accepts_normal_nested_paths() {
        assert_eq!(
            validate_rel_path("Photos/2026/beach (1).jpg").unwrap(),
            PathBuf::from("Photos").join("2026").join("beach (1).jpg")
        );
        assert_eq!(
            validate_rel_path(".hidden").unwrap(),
            PathBuf::from(".hidden")
        );
    }

    #[test]
    fn validates_well_formed_offer() {
        let offer = offer_with(&[("docs/a.txt", 3), ("docs/b.txt", 4)], &["docs"]);
        let validated = validate_offer(&offer).unwrap();
        assert_eq!(validated.total_bytes, 7);
        assert_eq!(validated.files.len(), 2);
        assert_eq!(validated.dirs.len(), 1);
    }

    #[test]
    fn rejects_conflicting_and_duplicate_names() {
        for bad in [
            offer_with(&[("a", 1), ("a/b", 1)], &[]),
            offer_with(&[("A.txt", 1), ("a.txt", 1)], &[]),
            offer_with(&[("a", 1)], &["a"]),
            offer_with(&[("a/b", 1)], &["a/b"]),
            offer_with(&[], &["x", "X"]),
        ] {
            assert!(validate_offer(&bad).is_err());
        }
    }

    #[test]
    fn rejects_mismatched_totals_and_versions() {
        let mut offer = offer_with(&[("a.txt", 10)], &[]);
        offer.total_bytes = 11;
        assert!(validate_offer(&offer).is_err());

        let mut offer = offer_with(&[("a.txt", 10)], &[]);
        offer.version = 99;
        assert!(validate_offer(&offer).is_err());
    }

    #[test]
    fn direct_address_validation() {
        assert!(parse_direct_address("192.168.1.42:51234").is_ok());
        assert!(parse_direct_address("127.0.0.1:5000").is_ok());
        assert!(parse_direct_address("192.168.1.42").is_err());
        assert!(parse_direct_address("0.0.0.0:5000").is_err());
        assert!(parse_direct_address("[::1]:5000").is_err());
        assert!(parse_direct_address("example.com:5000").is_err());
    }

    #[test]
    fn folder_component_is_sanitized() {
        assert_eq!(sanitize_folder_component("Alice's Laptop"), "Alice's Laptop");
        assert_eq!(sanitize_folder_component("../../etc"), "_.._etc");
        assert_eq!(sanitize_folder_component("CON"), "Device");
        assert_eq!(sanitize_folder_component("   "), "Device");
    }
}
