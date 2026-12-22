//! Sending files: `/Discover`, `/Ask`, `/Upload`, with progress, per-file
//! SHA-256, per-phase timeouts and cancellation.
//!
//! The protocol state machine and archive encoder are Owly's
//! (`owly_airdrop::proto::sender::Transfer` and
//! `owly_airdrop::driver::sender::prepare`). This module runs them itself
//! because the upstream driver hard-codes its timeouts and offers no
//! cancellation, and we need both to map a phase timeout to its own exit
//! code.

use std::future::Future;
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use owly_airdrop::driver::sender::{Event, Progress, prepare as prepare_archive};
use owly_airdrop::driver::tls;
use owly_airdrop::proto::archive::compress::Compressor;
use owly_airdrop::proto::mdns::{SUPPORTS_DVZIP, SUPPORTS_MIXED_TYPES, SUPPORTS_PIPELINING};
use owly_airdrop::proto::messages::Offer;
use owly_airdrop::proto::sender::{self, Action, Config, Outcome, ResponseReader, Transfer};

/// What to send.
#[derive(Debug, Clone)]
pub struct Options {
    /// The receiver's scoped address and port (from the SRV record when it
    /// was discovered).
    pub receiver: SocketAddrV6,
    /// The receiver's TXT `flags`, or `0` when unknown. Decides DVZip vs
    /// gzip (`UP-1b`).
    pub receiver_flags: u32,
    /// The name the receiver shows.
    pub name: String,
    /// The files to send in one transfer.
    pub files: Vec<PathBuf>,
    /// Force gzip CPIO instead of DVZip.
    pub gzip: bool,
    /// The limit for each phase: resolve, connect, `/Discover`, upload and
    /// the upload response. The `/Ask` wait has its own, usually longer,
    /// [`Options::ask_timeout`].
    pub timeout: Duration,
    /// How long to wait for a human to accept the `/Ask`.
    pub ask_timeout: Duration,
}

/// The result of a send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// The receiver accepted and the upload completed.
    Delivered,
    /// The receiver declined the `/Ask`.
    Declined,
}

/// Why a send did not reach a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// No receiver at the address, or the address is unreachable.
    Unreachable(String),
    /// The receiver answered, but not with a valid protocol message.
    Protocol(String),
    /// A phase exceeded [`Options::timeout`].
    Timeout(String),
    /// Ctrl-C, or the caller's cancellation channel.
    Cancelled,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Unreachable(s) | SendError::Protocol(s) | SendError::Timeout(s) => {
                f.write_str(s)
            }
            SendError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for SendError {}

/// What a receiver answered to `/Discover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverInfo {
    /// `ReceiverComputerName`.
    pub computer_name: String,
    /// `ReceiverModelName`, when present.
    pub model_name: Option<String>,
    /// Whether `ReceiverRecordData` was present (not verified).
    pub has_record: bool,
}

struct FileInfo {
    path: PathBuf,
    size: u64,
    hash: String,
}

/// The SHA-256 of a file's contents.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 64 << 10];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

/// `/Discover` on a connection of its own (DISCOVERING in §8.1).
pub async fn discover(
    receiver: SocketAddrV6,
    limit: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<ReceiverInfo, SendError> {
    crate::install_provider();
    cancelable(cancel, async move {
        let mut tls = connect(receiver, limit).await?;
        let response = timeout(limit, async {
            tls.write_all(&sender::discover_request())
                .await
                .map_err(|e| SendError::Protocol(format!("/Discover write: {e}")))?;
            tls.flush()
                .await
                .map_err(|e| SendError::Protocol(format!("/Discover flush: {e}")))?;
            read_response(&mut tls).await
        })
        .await
        .map_err(|_| {
            SendError::Timeout(format!(
                "/Discover at {receiver} timed out after {}s",
                limit.as_secs()
            ))
        })??;
        let _ = tls.shutdown().await;
        let receiver = sender::parse_discover_response(&response).ok_or_else(|| {
            SendError::Protocol("/Discover: the receiver did not return a computer name".into())
        })?;
        Ok(ReceiverInfo {
            computer_name: receiver.computer_name,
            model_name: receiver.model_name,
            has_record: receiver.record.is_some(),
        })
    })
    .await
}

/// A hashed file set and the archive built for it. `prepare` does the slow
/// local work; `send_prepared` does the network work, so a caller can
/// re-resolve the receiver after preparing and immediately before
/// `/Discover`.
pub struct Prepared {
    info: Vec<FileInfo>,
    offer: Offer,
    archive: std::fs::File,
    compressor: Compressor,
    len: u64,
    transfer_id: String,
    config: Config,
}

/// Hashes `options.files` (printing each SHA-256) and builds the upload
/// archive with the compression choice from [`Options::receiver_flags`].
pub async fn prepare(options: &Options) -> Result<Prepared, SendError> {
    crate::install_provider();
    let files = options.files.clone();
    let info = tokio::task::spawn_blocking(move || -> Result<Vec<FileInfo>, String> {
        let mut info = Vec::new();
        for path in &files {
            let metadata =
                std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if !metadata.is_file() {
                return Err(format!("{}: not a regular file", path.display()));
            }
            let hash = sha256_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
            info.push(FileInfo {
                path: path.clone(),
                size: metadata.len(),
                hash,
            });
        }
        if info.is_empty() {
            return Err("nothing to send".into());
        }
        Ok(info)
    })
    .await
    .map_err(|e| SendError::Protocol(format!("hashing files: {e}")))?
    .map_err(SendError::Protocol)?;
    for file in &info {
        println!("file: {} ({} bytes)", file.path.display(), file.size);
        println!("sha256: {}", file.hash);
    }

    let compressor = compressor(options.receiver_flags, options.gzip);
    let paths = options.files.clone();
    let (offer, archive, len) =
        tokio::task::spawn_blocking(move || prepare_archive(&paths, compressor))
            .await
            .map_err(|e| SendError::Protocol(format!("archive: {e}")))?
            .map_err(|e| SendError::Protocol(format!("archive: {e}")))?;
    let transfer_id = uuid_v4().map_err(|e| SendError::Protocol(format!("transfer id: {e}")))?;
    let config = Config::new(
        options.name.clone(),
        service_id().map_err(SendError::Protocol)?,
    );
    Ok(Prepared {
        info,
        offer,
        archive,
        compressor,
        len,
        transfer_id,
        config,
    })
}

/// Sends a prepared archive. `discovered` is the `/Discover` result when the
/// caller already asked (for `--peer-name` matching); otherwise `/Discover`
/// runs here, immediately after the caller's last resolution.
pub async fn send_prepared(
    options: &Options,
    prepared: Prepared,
    discovered: Option<ReceiverInfo>,
    events: Option<mpsc::UnboundedSender<Event>>,
    cancel: watch::Receiver<bool>,
) -> Result<Sent, SendError> {
    crate::install_provider();
    if *cancel.borrow() {
        return Err(SendError::Cancelled);
    }
    let Prepared {
        info,
        offer,
        archive,
        compressor,
        len,
        transfer_id,
        config,
    } = prepared;
    let mut cancel = cancel;
    let receiver = options.receiver;
    let limit = options.timeout;
    let discovered = match discovered {
        Some(discovered) => discovered,
        None => discover(receiver, limit, &mut cancel).await?,
    };
    print_receiver(&discovered, receiver);

    let mut transfer = Transfer::new(&config, &transfer_id, &offer, Some((compressor, len)));
    let mut tls = cancelable(&mut cancel, connect(receiver, limit)).await?;
    let mut archive = tokio::fs::File::from_std(archive);
    let mut buf = vec![0; 16 << 10];
    let mut deadline = Instant::now() + options.ask_timeout;
    let mut phase = "Ask";
    let mut eof = false;
    let mut answered = false;
    let mut cancel_open = true;
    loop {
        while let Some(action) = transfer.poll() {
            match action {
                Action::Transmit(bytes) => write(&mut tls, &bytes, limit, &mut cancel).await?,
                // The driver's own timers are replaced by the phase
                // deadline below, so a silent receiver is a timeout rather
                // than the driver's "declined".
                Action::SetTimer(_) => {}
                Action::Accepted => {
                    phase = "upload";
                    deadline = Instant::now() + limit;
                    if let Some(events) = &events {
                        let _ = events.send(Event::Accepted);
                    }
                }
                Action::SendUpload(head) => {
                    write(&mut tls, &head, limit, &mut cancel).await?;
                    let uploaded = timeout(
                        limit,
                        upload(&mut tls, &mut archive, limit, events.as_ref(), &mut cancel),
                    )
                    .await
                    .map_err(|_| {
                        SendError::Timeout(format!("upload timed out after {}s", limit.as_secs()))
                    })?;
                    uploaded?;
                    transfer.upload_sent();
                    phase = "upload response";
                    deadline = Instant::now() + limit;
                }
                Action::Done(outcome) => {
                    let _ = tls.shutdown().await;
                    return match outcome {
                        Outcome::Delivered => {
                            for file in &info {
                                println!(
                                    "delivered: {} ({} bytes) sha256 {}",
                                    file.path.display(),
                                    file.size,
                                    file.hash
                                );
                            }
                            Ok(Sent::Delivered)
                        }
                        Outcome::Declined if !answered => Err(SendError::Unreachable(format!(
                            "the receiver at {receiver} closed the connection before answering /Ask"
                        ))),
                        Outcome::Declined => {
                            for file in &info {
                                println!(
                                    "declined: {} ({} bytes) sha256 {}",
                                    file.path.display(),
                                    file.size,
                                    file.hash
                                );
                            }
                            Ok(Sent::Declined)
                        }
                        Outcome::Failed(reason) => Err(SendError::Protocol(reason)),
                    };
                }
            }
        }
        if *cancel.borrow() {
            return Err(SendError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(phase_timeout(phase, options.ask_timeout, limit));
        }
        tokio::select! {
            biased;
            changed = cancel.changed(), if cancel_open => {
                match changed {
                    Ok(()) if *cancel.borrow() => return Err(SendError::Cancelled),
                    Ok(()) => {}
                    Err(_) => cancel_open = false,
                }
            }
            _ = sleep_until(deadline) => {
                return Err(phase_timeout(phase, options.ask_timeout, limit));
            }
            read = tls.read(&mut buf), if !eof => {
                match read {
                    Ok(0) | Err(_) => {
                        eof = true;
                        transfer.receive_eof();
                    }
                    Ok(n) => {
                        answered = true;
                        transfer.receive(&buf[..n])
                    }
                }
            }
        }
    }
}

/// Sends `options.files`, preparing and `/Discover`ing without a separate
/// resolution step.
pub async fn send(
    options: &Options,
    events: Option<mpsc::UnboundedSender<Event>>,
    cancel: watch::Receiver<bool>,
) -> Result<Sent, SendError> {
    let prepared = prepare(options).await?;
    send_prepared(options, prepared, None, events, cancel).await
}

fn print_receiver(discovered: &ReceiverInfo, receiver: SocketAddrV6) {
    match &discovered.model_name {
        Some(model) => println!(
            "receiver: {:?} ({model}) at [{}%{}]:{}",
            discovered.computer_name,
            receiver.ip(),
            receiver.scope_id(),
            receiver.port()
        ),
        None => println!(
            "receiver: {:?} at [{}%{}]:{}",
            discovered.computer_name,
            receiver.ip(),
            receiver.scope_id(),
            receiver.port()
        ),
    }
    if discovered.has_record {
        println!("  sender record: present (not verified; Everyone mode only)");
    }
}

/// A random 6-byte SenderID, as `sharingd` uses (MDNS-3).
pub fn service_id() -> Result<String, String> {
    let mut bytes = [0u8; 6];
    getrandom::fill(&mut bytes).map_err(|e| format!("getrandom: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// DVZip unless the receiver's TXT `flags` leave it out (`UP-1b`). `0` is a
/// receiver whose TXT has not arrived, so it gets DVZip too.
fn compressor(receiver_flags: u32, gzip: bool) -> Compressor {
    if gzip {
        return Compressor::Gzip;
    }
    let known = receiver_flags & (SUPPORTS_PIPELINING | SUPPORTS_MIXED_TYPES) != 0;
    if known && receiver_flags & SUPPORTS_DVZIP == 0 {
        Compressor::Gzip
    } else {
        Compressor::DvZip
    }
}

async fn connect(
    receiver: SocketAddrV6,
    limit: Duration,
) -> Result<TlsStream<TcpStream>, SendError> {
    let config =
        tls::client_config(None).map_err(|e| SendError::Protocol(format!("TLS config: {e}")))?;
    let connector = TlsConnector::from(config);
    let stream = timeout(limit, TcpStream::connect(receiver))
        .await
        .map_err(|_| {
            SendError::Timeout(format!(
                "connect to {receiver} timed out after {}s",
                limit.as_secs()
            ))
        })?
        .map_err(|e| classify(receiver, e))?;
    stream
        .set_nodelay(true)
        .map_err(|e| SendError::Protocol(format!("TCP_NODELAY: {e}")))?;
    timeout(limit, connector.connect(tls::server_name(), stream))
        .await
        .map_err(|_| {
            SendError::Timeout(format!(
                "TLS handshake with {receiver} timed out after {}s",
                limit.as_secs()
            ))
        })?
        .map_err(|e| SendError::Protocol(format!("TLS handshake with {receiver}: {e}")))
}

fn classify(receiver: SocketAddrV6, error: std::io::Error) -> SendError {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::TimedOut => SendError::Timeout(format!("connect to {receiver}: {error}")),
        ErrorKind::ConnectionRefused
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::AddrNotAvailable => {
            SendError::Unreachable(format!("receiver unreachable at {receiver}: {error}"))
        }
        _ => SendError::Unreachable(format!("connect to {receiver}: {error}")),
    }
}

/// A phase timeout, worded for the phase. The `/Ask` wait is a human
/// accepting on the receiver, so it says so.
fn phase_timeout(phase: &str, ask_timeout: Duration, limit: Duration) -> SendError {
    if phase == "Ask" {
        SendError::Timeout(format!(
            "timed out waiting for the receiver to accept /Ask after {}s",
            ask_timeout.as_secs()
        ))
    } else {
        SendError::Timeout(format!("{phase} timed out after {}s", limit.as_secs()))
    }
}

/// Runs `future` until it finishes or `cancel` becomes true.
async fn cancelable<T, F>(cancel: &mut watch::Receiver<bool>, future: F) -> Result<T, SendError>
where
    F: Future<Output = Result<T, SendError>>,
{
    tokio::pin!(future);
    let mut open = true;
    loop {
        tokio::select! {
            biased;
            changed = cancel.changed(), if open => {
                match changed {
                    Ok(()) if *cancel.borrow() => return Err(SendError::Cancelled),
                    Ok(()) => {}
                    Err(_) => open = false,
                }
            }
            result = &mut future => return result,
        }
    }
}

async fn read_response(stream: &mut TlsStream<TcpStream>) -> Result<sender::Response, SendError> {
    let mut reader = ResponseReader::new();
    let mut buf = vec![0; 16 << 10];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| SendError::Protocol(format!("/Discover read: {e}")))?;
        let result = if n == 0 {
            reader.receive_eof().map(Some)
        } else {
            reader.receive(&buf[..n])
        };
        match result {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(e) => return Err(SendError::Protocol(format!("/Discover: {e}"))),
        }
    }
}

async fn write<S>(
    stream: &mut S,
    bytes: &[u8],
    limit: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), SendError>
where
    S: AsyncWriteExt + Unpin,
{
    cancelable(cancel, async {
        timeout(limit, async {
            stream
                .write_all(bytes)
                .await
                .map_err(|e| SendError::Protocol(format!("write: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| SendError::Protocol(format!("flush: {e}")))
        })
        .await
        .map_err(|_| SendError::Timeout("the receiver stopped reading".into()))?
    })
    .await
}

async fn upload(
    stream: &mut TlsStream<TcpStream>,
    file: &mut tokio::fs::File,
    limit: Duration,
    events: Option<&mpsc::UnboundedSender<Event>>,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), SendError> {
    let total = file
        .metadata()
        .await
        .map_err(|e| SendError::Protocol(format!("archive: {e}")))?
        .len();
    let mut buf = vec![0; 64 << 10];
    let mut sent = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| SendError::Protocol(format!("archive: {e}")))?;
        if n == 0 {
            break;
        }
        write(stream, &buf[..n], limit, cancel).await?;
        sent += n as u64;
        if let Some(events) = events {
            let _ = events.send(Event::Progress(Progress { sent, total }));
        }
    }
    Ok(())
}

/// A fresh transfer ID: an uppercase UUID v4 (§6.4).
fn uuid_v4() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("getrandom: {e}"))?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn hashes_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x");
        std::fs::File::create(&path)
            .unwrap()
            .write_all(b"abc")
            .unwrap();
        assert_eq!(
            sha256_file(&path).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn service_ids_are_twelve_hex_digits() {
        let id = service_id().unwrap();
        assert_eq!(id.len(), 12);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(id, service_id().unwrap());
    }

    #[test]
    fn transfer_ids_are_uppercase_uuid_v4() {
        let id = uuid_v4().unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "A" | "B"));
        assert_ne!(id, uuid_v4().unwrap());
    }

    #[test]
    fn gzip_only_when_the_receiver_or_the_user_asks() {
        assert_eq!(compressor(0x089, false), Compressor::Gzip);
        assert_eq!(compressor(0x08b, false), Compressor::DvZip);
        assert_eq!(compressor(0x3fb, false), Compressor::DvZip);
        assert_eq!(compressor(0, false), Compressor::DvZip);
        assert_eq!(compressor(0x001, false), Compressor::DvZip);
        assert_eq!(compressor(0x08b, true), Compressor::Gzip);
    }
}
