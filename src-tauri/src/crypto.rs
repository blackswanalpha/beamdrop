//! End-to-end encryption for each TCP connection.
//!
//! BeamDrop uses the Noise Protocol Framework (`Noise_XX_25519_ChaChaPoly_BLAKE2s`):
//! * X25519 for key agreement
//! * ChaCha20-Poly1305 for authenticated encryption
//! * BLAKE2s for hashing
//!
//! XX authenticates both peers' static keys. The initiator also pins the responder's
//! key to the key advertised in LAN discovery, preventing a silent man-in-the-middle
//! swap between discovery and the TCP connection.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use snow::{Builder, TransportState};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub const MAX_NOISE_MESSAGE: usize = 65_535;
pub const MAX_NOISE_PLAINTEXT: usize = MAX_NOISE_MESSAGE - 16;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
    #[error("encryption error: {0}")]
    Noise(#[from] snow::Error),
    #[error("security handshake timed out")]
    Timeout,
    #[error("{0}")]
    Protocol(String),
}

pub struct StaticKey {
    private: Vec<u8>,
    public: Vec<u8>,
}

impl StaticKey {
    pub fn generate() -> Result<Self, SecurityError> {
        let keypair = Builder::new(noise_params()?).generate_keypair()?;
        Ok(Self {
            private: keypair.private,
            public: keypair.public,
        })
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }
}

pub fn noise_params() -> Result<snow::params::NoiseParams, SecurityError> {
    NOISE_PARAMS
        .parse()
        .map_err(|_| SecurityError::Protocol("Invalid built-in Noise parameters.".to_string()))
}

pub fn encode_public_key(public_key: &[u8]) -> String {
    BASE64.encode(public_key)
}

pub fn decode_public_key(encoded: &str) -> Result<Vec<u8>, SecurityError> {
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| SecurityError::Protocol("Invalid public key encoding.".to_string()))?;
    if bytes.len() != 32 {
        return Err(SecurityError::Protocol(
            "Invalid public key length.".to_string(),
        ));
    }
    Ok(bytes)
}

/// An authenticated, encrypted frame channel over a TCP stream.
///
/// Every `send`/`recv` exchanges one length-prefixed Noise transport message.
/// Both are cancel-safe: a partly received frame stays in `received` and a
/// partly sent one in `outgoing`, so the next call carries on where the dropped
/// one stopped.
pub struct SecureChannel {
    stream: TcpStream,
    transport: TransportState,
    /// Encrypted frames, of which the first `sent` bytes are on their way.
    outgoing: Vec<u8>,
    sent: usize,
    /// Bytes read from the socket; everything before `consumed` was handled.
    received: Vec<u8>,
    consumed: usize,
}

/// How much to ask the socket for at a time.
const RECEIVE_CHUNK: usize = 256 * 1024;

impl SecureChannel {
    /// Sender side of the handshake.
    pub async fn initiator(
        mut stream: TcpStream,
        key: &StaticKey,
        expected_remote: Option<&[u8]>,
        step_timeout: Duration,
    ) -> Result<Self, SecurityError> {
        let mut handshake = Builder::new(noise_params()?)
            .local_private_key(&key.private)
            .build_initiator()?;
        let mut buffer = vec![0u8; MAX_NOISE_MESSAGE];

        // -> e
        let written = handshake.write_message(&[], &mut buffer)?;
        timeout(step_timeout, write_raw_frame(&mut stream, &buffer[..written]))
            .await
            .map_err(|_| SecurityError::Timeout)??;

        // <- e, ee, s, es
        let reply = timeout(step_timeout, read_raw_frame(&mut stream))
            .await
            .map_err(|_| SecurityError::Timeout)??;
        handshake.read_message(&reply, &mut buffer)?;

        // Pin the responder's static key to what discovery advertised (when known).
        if let Some(expected) = expected_remote {
            match handshake.get_remote_static() {
                Some(actual) if actual == expected => {}
                _ => {
                    return Err(SecurityError::Protocol(
                        "The other device's security key didn't match its discovery announcement. The transfer was stopped to keep you safe."
                            .to_string(),
                    ))
                }
            }
        }

        // -> s, se
        let written = handshake.write_message(&[], &mut buffer)?;
        timeout(step_timeout, write_raw_frame(&mut stream, &buffer[..written]))
            .await
            .map_err(|_| SecurityError::Timeout)??;

        let transport = handshake.into_transport_mode()?;
        Ok(Self::new(stream, transport))
    }

    fn new(stream: TcpStream, transport: TransportState) -> Self {
        Self {
            stream,
            transport,
            outgoing: Vec::new(),
            sent: 0,
            received: Vec::new(),
            consumed: 0,
        }
    }

    /// Receiver side of the handshake.
    pub async fn responder(
        mut stream: TcpStream,
        key: &StaticKey,
        step_timeout: Duration,
    ) -> Result<Self, SecurityError> {
        let mut handshake = Builder::new(noise_params()?)
            .local_private_key(&key.private)
            .build_responder()?;
        let mut buffer = vec![0u8; MAX_NOISE_MESSAGE];

        // -> e
        let first = timeout(step_timeout, read_raw_frame(&mut stream))
            .await
            .map_err(|_| SecurityError::Timeout)??;
        handshake.read_message(&first, &mut buffer)?;

        // <- e, ee, s, es
        let written = handshake.write_message(&[], &mut buffer)?;
        timeout(step_timeout, write_raw_frame(&mut stream, &buffer[..written]))
            .await
            .map_err(|_| SecurityError::Timeout)??;

        // -> s, se
        let third = timeout(step_timeout, read_raw_frame(&mut stream))
            .await
            .map_err(|_| SecurityError::Timeout)??;
        handshake.read_message(&third, &mut buffer)?;

        let transport = handshake.into_transport_mode()?;
        Ok(Self::new(stream, transport))
    }

    pub async fn send(&mut self, plaintext: &[u8]) -> Result<(), SecurityError> {
        if plaintext.len() > MAX_NOISE_PLAINTEXT {
            return Err(SecurityError::Protocol(
                "Internal error: frame is too large to encrypt.".to_string(),
            ));
        }
        // Length prefix and ciphertext go out in one write, so a small frame
        // never becomes two packets.
        let start = self.outgoing.len();
        self.outgoing.resize(start + 2 + plaintext.len() + 16, 0);
        let written = self
            .transport
            .write_message(plaintext, &mut self.outgoing[start + 2..])?;
        self.outgoing[start..start + 2].copy_from_slice(&(written as u16).to_be_bytes());
        self.outgoing.truncate(start + 2 + written);
        while self.sent < self.outgoing.len() {
            // `write` is cancel-safe: if dropped, no bytes were taken.
            match self.stream.write(&self.outgoing[self.sent..]).await? {
                0 => return Err(SecurityError::Io(std::io::ErrorKind::WriteZero.into())),
                written => self.sent += written,
            }
        }
        self.outgoing.clear();
        self.sent = 0;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, SecurityError> {
        loop {
            if let Some(length) = self.buffered_frame_length()? {
                let start = self.consumed + 2;
                let mut plaintext = vec![0u8; length];
                let read = self
                    .transport
                    .read_message(&self.received[start..start + length], &mut plaintext)?;
                self.consumed = start + length;
                plaintext.truncate(read);
                return Ok(plaintext);
            }
            if self.consumed > 0 {
                self.received.drain(..self.consumed);
                self.consumed = 0;
            }
            self.received.reserve(RECEIVE_CHUNK);
            // `read_buf` is cancel-safe: if dropped, no bytes were taken.
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(SecurityError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    /// Length of the next ciphertext if it has arrived completely.
    fn buffered_frame_length(&self) -> Result<Option<usize>, SecurityError> {
        let pending = &self.received[self.consumed..];
        let Some(header) = pending.get(..2) else {
            return Ok(None);
        };
        let length = checked_frame_length([header[0], header[1]])?;
        Ok((pending.len() >= 2 + length).then_some(length))
    }

    /// Returns true when the remote side has sent bytes we have not read yet,
    /// or has closed its side of the connection. This only peeks at the socket:
    /// it never consumes data and never blocks, so a sender streaming data can
    /// cheaply check between frames whether the receiver sent CANCEL or ERROR.
    pub fn peer_has_data(&self) -> bool {
        use std::task::{Context, Poll, Wake, Waker};

        if self.consumed < self.received.len() {
            return true;
        }

        struct NoopWake;
        impl Wake for NoopWake {
            fn wake(self: std::sync::Arc<Self>) {}
            fn wake_by_ref(self: &std::sync::Arc<Self>) {}
        }

        let waker = Waker::from(std::sync::Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        let mut buffer = [0u8; 1];
        let mut read_buf = tokio::io::ReadBuf::new(&mut buffer);
        // `Ready(Ok(0))` means the peer closed the connection, which is also
        // something the caller has to react to.
        matches!(
            self.stream.poll_peek(&mut context, &mut read_buf),
            Poll::Ready(Ok(_))
        )
    }
}

async fn write_raw_frame(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), SecurityError> {
    if bytes.is_empty() || bytes.len() > MAX_NOISE_MESSAGE {
        return Err(SecurityError::Protocol(
            "Invalid encrypted frame length.".to_string(),
        ));
    }
    let mut frame = Vec::with_capacity(2 + bytes.len());
    frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(bytes);
    stream.write_all(&frame).await?;
    Ok(())
}

fn checked_frame_length(header: [u8; 2]) -> Result<usize, SecurityError> {
    let length = u16::from_be_bytes(header) as usize;
    // A Noise message is at least a 16-byte authentication tag.
    if !(16..=MAX_NOISE_MESSAGE).contains(&length) {
        return Err(SecurityError::Protocol(
            "Received an invalid encrypted frame.".to_string(),
        ));
    }
    Ok(length)
}

async fn read_raw_frame(stream: &mut TcpStream) -> Result<Vec<u8>, SecurityError> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let length = checked_frame_length(header)?;
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let server = accept.await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn encrypted_channel_round_trip_and_key_pinning() {
        let alice = StaticKey::generate().unwrap();
        let bob = StaticKey::generate().unwrap();
        let (client, server) = connected_pair().await;
        let step = Duration::from_secs(5);

        let responder_key = bob.public().to_vec();
        let bob_public = responder_key.clone();
        let server_task = tokio::spawn(async move {
            let mut channel = SecureChannel::responder(server, &bob, step).await.unwrap();
            let msg = channel.recv().await.unwrap();
            assert_eq!(msg, b"hello from alice");
            channel.send(b"hello from bob").await.unwrap();
        });

        let mut channel = SecureChannel::initiator(client, &alice, Some(&responder_key), step)
            .await
            .unwrap();
        channel.send(b"hello from alice").await.unwrap();
        let reply = channel.recv().await.unwrap();
        assert_eq!(reply, b"hello from bob");
        server_task.await.unwrap();
        assert_ne!(alice.public(), bob_public.as_slice());
    }

    /// Pressing Cancel drops a pending `recv`; the stream must stay readable.
    #[tokio::test]
    async fn dropped_recv_never_loses_data() {
        let alice = StaticKey::generate().unwrap();
        let bob = StaticKey::generate().unwrap();
        let (client, server) = connected_pair().await;
        let step = Duration::from_secs(5);
        let sender = tokio::spawn(async move {
            let mut channel = SecureChannel::initiator(client, &alice, None, step).await.unwrap();
            for index in 0..400u32 {
                let body = vec![index as u8; 59_000];
                channel.send(&body).await.unwrap();
                tokio::task::yield_now().await;
            }
            channel
        });
        let mut channel = SecureChannel::responder(server, &bob, step).await.unwrap();
        let mut next = 0u32;
        while next < 400 {
            tokio::select! {
                biased;
                message = channel.recv() => {
                    let message = message.unwrap();
                    assert_eq!(message.len(), 59_000);
                    assert!(message.iter().all(|byte| *byte == next as u8));
                    next += 1;
                }
                _ = tokio::task::yield_now() => {}
            }
        }
        sender.await.unwrap();
    }

    /// Pressing Cancel drops a pending `send`; what follows must stay readable.
    #[tokio::test]
    async fn dropped_send_never_breaks_the_stream() {
        let alice = StaticKey::generate().unwrap();
        let bob = StaticKey::generate().unwrap();
        let (client, server) = connected_pair().await;
        let step = Duration::from_secs(5);
        let receiver = tokio::spawn(async move { SecureChannel::responder(server, &bob, step).await.unwrap() });
        let mut sender = SecureChannel::initiator(client, &alice, None, step).await.unwrap();
        let mut receiver = receiver.await.unwrap();

        // Nobody is reading, so at some point a send gets stuck halfway.
        let body = vec![7u8; 59_000];
        let mut started = 0;
        loop {
            started += 1;
            if timeout(Duration::from_millis(100), sender.send(&body)).await.is_err() {
                break;
            }
        }
        let last = tokio::spawn(async move { sender.send(b"cancel").await.map(|()| sender) });
        for _ in 0..started {
            assert!(receiver.recv().await.unwrap() == body);
        }
        assert_eq!(receiver.recv().await.unwrap(), b"cancel");
        last.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn initiator_rejects_unexpected_responder_key() {
        let alice = StaticKey::generate().unwrap();
        let bob = StaticKey::generate().unwrap();
        let mallory = StaticKey::generate().unwrap();
        let (client, server) = connected_pair().await;
        let step = Duration::from_secs(5);

        let server_task = tokio::spawn(async move {
            let _ = SecureChannel::responder(server, &bob, step).await;
        });

        let result =
            SecureChannel::initiator(client, &alice, Some(mallory.public()), step).await;
        assert!(matches!(result, Err(SecurityError::Protocol(_))));
        let _ = server_task.await;
    }
}
