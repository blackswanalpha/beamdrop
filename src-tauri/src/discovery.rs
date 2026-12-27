//! UDP LAN discovery packet encoding and validation.

use crate::protocol::{Announce, DISCOVERY_MAGIC, DISCOVERY_PROTOCOL};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use uuid::Uuid;

pub const MAX_ANNOUNCE_BYTES: usize = 1500;

pub fn build_packet(
    id: &str,
    name: &str,
    tcp_port: u16,
    public_key: &[u8],
    platform: &str,
) -> Vec<u8> {
    let announce = Announce {
        magic: DISCOVERY_MAGIC.to_string(),
        v: DISCOVERY_PROTOCOL,
        id: id.to_string(),
        name: name.to_string(),
        port: tcp_port,
        public_key: BASE64.encode(public_key),
        platform: platform.to_string(),
    };
    serde_json::to_vec(&announce).unwrap_or_default()
}

/// Parse and validate an untrusted announcement datagram.
pub fn parse_packet(bytes: &[u8]) -> Option<Announce> {
    if bytes.is_empty() || bytes.len() > MAX_ANNOUNCE_BYTES {
        return None;
    }
    let mut announce: Announce = serde_json::from_slice(bytes).ok()?;
    if announce.magic != DISCOVERY_MAGIC || announce.v != DISCOVERY_PROTOCOL {
        return None;
    }
    // Only accept canonical UUID node IDs. This also guarantees an announcement can
    // never spoof the reserved "manual:" peer-ID namespace.
    let parsed_id = Uuid::parse_str(&announce.id).ok()?;
    announce.id = parsed_id.to_string();
    if announce.port == 0 {
        return None;
    }

    let key = BASE64.decode(&announce.public_key).ok()?;
    if key.len() != 32 {
        return None;
    }
    announce.public_key = BASE64.encode(key);

    let name = sanitize_display_name(&announce.name);
    announce.name = name;

    let platform = announce.platform.trim().to_ascii_lowercase();
    announce.platform = match platform.as_str() {
        "windows" | "macos" | "linux" => platform,
        _ => "unknown".to_string(),
    };
    Some(announce)
}

fn sanitize_display_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let limited: String = joined.chars().take(32).collect();
    let trimmed = limited.trim();
    if trimmed.is_empty() {
        "Laptop".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_valid_announcement() {
        let id = Uuid::new_v4().to_string();
        let key = [7u8; 32];
        let bytes = build_packet(&id, "Alice's Laptop", 51234, &key, "windows");
        assert!(bytes.len() <= MAX_ANNOUNCE_BYTES);
        let parsed = parse_packet(&bytes).unwrap();
        assert_eq!(parsed.id, id);
        assert_eq!(parsed.name, "Alice's Laptop");
        assert_eq!(parsed.port, 51234);
        assert_eq!(parsed.platform, "windows");
    }

    #[test]
    fn rejects_malformed_packets() {
        assert!(parse_packet(b"").is_none());
        assert!(parse_packet(b"not json").is_none());
        assert!(parse_packet(&vec![b'x'; MAX_ANNOUNCE_BYTES + 1]).is_none());

        let id = Uuid::new_v4().to_string();
        let mut packet: serde_json::Value =
            serde_json::from_slice(&build_packet(&id, "Laptop", 1234, &[1u8; 32], "linux")).unwrap();

        packet["magic"] = serde_json::json!("somethingelse");
        assert!(parse_packet(&serde_json::to_vec(&packet).unwrap()).is_none());

        packet["magic"] = serde_json::json!(DISCOVERY_MAGIC);
        packet["id"] = serde_json::json!("manual:127.0.0.1:1234");
        assert!(parse_packet(&serde_json::to_vec(&packet).unwrap()).is_none());

        packet["id"] = serde_json::json!(id);
        packet["public_key"] = serde_json::json!("AAAA");
        assert!(parse_packet(&serde_json::to_vec(&packet).unwrap()).is_none());

        packet["public_key"] = serde_json::json!(BASE64.encode([2u8; 32]));
        packet["port"] = serde_json::json!(0);
        assert!(parse_packet(&serde_json::to_vec(&packet).unwrap()).is_none());
    }
}
