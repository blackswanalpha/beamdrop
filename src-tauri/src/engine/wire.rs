//! Frame helpers for the encrypted channel: one encrypted Noise message carries
//! `[frame type byte][payload]`.

use crate::crypto::{SecureChannel, SecurityError};
use crate::protocol::clean_name;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;
use tokio::time::timeout;

pub(super) const MAX_FRAME_PAYLOAD: usize = crate::crypto::MAX_NOISE_PLAINTEXT - 1;
const MAX_ERROR_CHARS: usize = 600;

/// Normalize a platform identifier received from the network.
pub(crate) fn normalize_platform(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" => "windows",
        "macos" => "macos",
        "linux" => "linux",
        "android" => "android",
        _ => "unknown",
    }
}

/// Human-friendly explanation of a transport failure.
pub(crate) fn describe_net_error(error: &SecurityError, peer: &str) -> String {
    match error {
        SecurityError::Protocol(message) => message.clone(),
        SecurityError::Timeout => format!(
            "Timed out while talking to {peer}. Make sure BeamDrop is open on that device and allowed through its firewall."
        ),
        SecurityError::Noise(_) => format!(
            "The encrypted connection with {peer} couldn't be verified, so the transfer was stopped."
        ),
        SecurityError::Io(io) => describe_io_error(io, peer),
    }
}

fn describe_io_error(io: &std::io::Error, peer: &str) -> String {
    match io.kind() {
        std::io::ErrorKind::ConnectionRefused => format!(
            "{peer} refused the connection. Make sure BeamDrop is open on that device and the address matches."
        ),
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::UnexpectedEof => {
            format!("{peer} disconnected before the transfer finished.")
        }
        std::io::ErrorKind::TimedOut => format!(
            "Timed out while talking to {peer}. Check that both devices are still on the same Wi-Fi."
        ),
        _ => format!("Network error while talking to {peer}: {io}"),
    }
}

pub(crate) fn describe_connect_error(
    io: &std::io::Error,
    peer: &str,
    addr: std::net::SocketAddr,
) -> String {
    match io.kind() {
        std::io::ErrorKind::ConnectionRefused => format!(
            "Couldn't reach {peer} at {addr} (connection refused). Make sure BeamDrop is open on that device. If it was opened manually, its direct address may have changed after a restart."
        ),
        std::io::ErrorKind::TimedOut => format!(
            "Connecting to {peer} at {addr} timed out. Make sure both devices are on the same Wi-Fi and that BeamDrop is allowed through the other device's firewall."
        ),
        _ => format!("Couldn't connect to {peer} at {addr}: {io}"),
    }
}

/// Notice within about a minute that the other device lost its network or power,
/// even while nothing is being sent to it.
pub(super) fn detect_dead_peer(stream: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

pub(super) async fn recv_frame(channel: &mut SecureChannel) -> Result<(u8, Vec<u8>), SecurityError> {
    let mut data = channel.recv().await?;
    if data.is_empty() {
        return Err(SecurityError::Protocol(
            "Received an empty message from the other device.".to_string(),
        ));
    }
    let kind = data[0];
    data.remove(0);
    Ok((kind, data))
}

pub(super) async fn recv_frame_timeout(
    channel: &mut SecureChannel,
    wait: Duration,
) -> Result<(u8, Vec<u8>), SecurityError> {
    match timeout(wait, recv_frame(channel)).await {
        Ok(result) => result,
        Err(_) => Err(SecurityError::Timeout),
    }
}

pub(super) async fn send_frame(
    channel: &mut SecureChannel,
    kind: u8,
    payload: &[u8],
) -> Result<(), SecurityError> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(SecurityError::Protocol(
            "Internal error: message is too large to send.".to_string(),
        ));
    }
    let mut buffer = Vec::with_capacity(payload.len() + 1);
    buffer.push(kind);
    buffer.extend_from_slice(payload);
    channel.send(&buffer).await
}

pub(super) async fn send_frame_timeout(
    channel: &mut SecureChannel,
    kind: u8,
    payload: &[u8],
    wait: Duration,
) -> Result<(), SecurityError> {
    match timeout(wait, send_frame(channel, kind, payload)).await {
        Ok(result) => result,
        Err(_) => Err(SecurityError::Timeout),
    }
}

pub(super) async fn send_json_frame<T: Serialize>(
    channel: &mut SecureChannel,
    kind: u8,
    value: &T,
) -> Result<(), SecurityError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        SecurityError::Protocol(format!("Could not encode an outgoing message: {error}"))
    })?;
    send_frame(channel, kind, &bytes).await
}

pub(super) async fn send_json_frame_timeout<T: Serialize>(
    channel: &mut SecureChannel,
    kind: u8,
    value: &T,
    wait: Duration,
) -> Result<(), SecurityError> {
    match timeout(wait, send_json_frame(channel, kind, value)).await {
        Ok(result) => result,
        Err(_) => Err(SecurityError::Timeout),
    }
}

pub(super) fn decode_json<T: DeserializeOwned>(kind: u8, payload: &[u8]) -> Result<T, String> {
    serde_json::from_slice(payload)
        .map_err(|_| format!("Received an invalid message (type {kind}) from the other device."))
}

/// What the other side says went wrong, in a way that can't be mistaken for a
/// problem on this side.
pub(super) fn remote_error(peer: &str, payload: &[u8]) -> String {
    format!("{peer} reported a problem: {}", error_text(payload))
}

pub(super) fn error_text(payload: &[u8]) -> String {
    let text: String = clean_name(&String::from_utf8_lossy(payload))
        .chars()
        .take(MAX_ERROR_CHARS)
        .collect();
    if text.is_empty() {
        "The other device reported an error.".to_string()
    } else {
        text
    }
}

pub(super) fn truncate_error(message: &str) -> String {
    let trimmed = message.trim();
    let limited: String = trimmed.chars().take(MAX_ERROR_CHARS).collect();
    if limited.is_empty() {
        "Something went wrong on the other device.".to_string()
    } else {
        limited
    }
}

/// Send an ERROR frame, ignoring failures (best effort on teardown paths).
pub(super) async fn send_error_best_effort(channel: &mut SecureChannel, message: &str) {
    let text = truncate_error(message);
    let _ = send_frame_timeout(channel, crate::protocol::FRAME_ERROR, text.as_bytes(), Duration::from_millis(1500))
        .await;
}

/// Send a CANCEL frame, ignoring failures (best effort on teardown paths).
pub(super) async fn send_cancel_best_effort(channel: &mut SecureChannel) {
    // The rest of a frame that Cancel interrupted goes out first, which takes a
    // while on a slow network.
    let _ = send_frame_timeout(channel, crate::protocol::FRAME_CANCEL, &[], Duration::from_secs(60)).await;
}
