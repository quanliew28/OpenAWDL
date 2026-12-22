//! The receiving side: a TLS server on one scoped IPv6 address, interactive
//! consent, streaming extraction into a staging directory, progress,
//! SHA-256 and cancellation.
//!
//! The archive and its safety rules come from `owly_airdrop`'s protocol
//! core; this module decides when to accept, where bytes go and what to
//! report. It never executes a received file and never sets an executable bit.
//!
//! Security boundaries added here on top of the upstream state machine:
//! - an acceptance authorizes exactly the files and sizes in its `/Ask`; the
//!   upload is tied to that connection's accepted `/Ask` (and its
//!   `TransferID` when present) and a listed file that arrives larger than
//!   its declared size ends the transfer;
//! - every connection is tracked in a [`JoinSet`], at most
//!   `max_connections` run at once, and shutdown cancels them, waits a
//!   bounded time and drops every incomplete staging directory;
//! - uploads reserve bytes from one shared [`Budget`] before writing.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

use owly_airdrop::driver::tls::{self, Identity};
use owly_airdrop::proto::archive::extract::RelPath;
use owly_airdrop::proto::http;
use owly_airdrop::proto::messages::{AskFile, AskRequest, DiscoverRequest, Offer};
use owly_airdrop::proto::receiver::{Answer, Config, Connection, Event};

use crate::staging::Staging;
use crate::storage::{Budget, RESERVE_SLACK, Reservation, SAFETY_MARGIN};

pub use crate::storage::free_bytes;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long shutdown waits for connection tasks to drop their staging before
/// aborting them.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
/// An upload must bring at least this much in every `RATE_WINDOW`, about
/// 1 KiB/s, or it ends: a trickle would otherwise hold the connection open.
const MIN_UPLOAD_BYTES: u64 = 32 << 10;
const RATE_WINDOW: Duration = Duration::from_secs(30);
/// Report progress at most this often, so a fast peer can't flood the
/// frontend channel.
const REPORT_EVERY: Duration = Duration::from_millis(100);

/// Tuning for one receiver.
#[derive(Debug, Clone)]
pub struct Options {
    /// Names, media capabilities and the upload/extract limits.
    pub config: Config,
    /// Where completed uploads are moved.
    pub destination: PathBuf,
    /// Connections served at once.
    pub max_connections: usize,
    /// A connection with no traffic for this long, and no prompt up, closes.
    pub idle_timeout: Duration,
    /// The shared storage budget. `None` derives one from the destination's
    /// free space and the uncompressed cap in `config`.
    pub budget: Option<Arc<Budget>>,
}

impl Options {
    /// The defaults the CLI uses: 16 connections, 60 s idle.
    pub fn new(config: Config, destination: PathBuf) -> Self {
        Options {
            config,
            destination,
            max_connections: 16,
            idle_timeout: Duration::from_secs(60),
            budget: None,
        }
    }
}

/// What a run did, after shutdown has waited for every connection task.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunSummary {
    /// Transfers whose files were moved into the destination.
    pub completed: u64,
    /// Transfers that failed, were refused or were cancelled.
    pub failed: u64,
}

#[derive(Debug, Default)]
struct Stats {
    completed: AtomicU64,
    failed: AtomicU64,
}

impl Stats {
    fn summary(&self) -> RunSummary {
        RunSummary {
            completed: self.completed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
        }
    }

    fn completed(&self) {
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    fn failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }
}

/// An `/Ask` waiting for the user. Dropping it declines.
#[derive(Debug)]
pub struct Request {
    /// The transfer's id, shared with its progress and result events.
    pub id: u64,
    /// The sender's address.
    pub peer: SocketAddrV6,
    /// The parsed request, including the sender's name and file list.
    pub ask: AskRequest,
    /// The sum of the offered file sizes, when every one is known.
    pub offered: Option<u64>,
    reply: oneshot::Sender<Answer>,
}

impl Request {
    /// Accepts this one transfer.
    pub fn accept(self) {
        let _ = self.reply.send(Answer::Accept);
    }

    /// Declines this transfer.
    pub fn decline(self) {
        let _ = self.reply.send(Answer::Decline);
    }

    /// The canonical `/Ask` hash shown by the frontend.
    pub fn sha256(&self) -> String {
        crate::consent::request_sha256(&self.ask)
    }
}

/// What the frontend needs to know.
#[derive(Debug)]
pub enum ReceiverEvent {
    /// A sender ran `/Discover`.
    Discovered {
        /// The sender's address.
        peer: SocketAddrV6,
        /// Its (mostly empty) discovery request.
        request: DiscoverRequest,
    },
    /// A sender asks to transfer something. Answer it.
    Request(Request),
    /// The sender left before the prompt was answered.
    Withdrawn {
        /// The transfer's id.
        id: u64,
    },
    /// An accepted link share. Shown, never opened.
    Urls {
        /// The transfer's id.
        id: u64,
        /// The URLs the sender offered.
        urls: Vec<String>,
    },
    /// Bytes of one upload written so far.
    Progress {
        /// The transfer's id.
        id: u64,
        /// Uncompressed bytes written.
        received: u64,
        /// The total the `/Ask` announced, when known.
        total: Option<u64>,
    },
    /// One file finished; its SHA-256 is over the extracted contents.
    File {
        /// The transfer's id.
        id: u64,
        /// The archive path, `./name` without the `./`.
        path: String,
        /// Its uncompressed size.
        bytes: u64,
        /// Lowercase hex SHA-256.
        sha256: String,
    },
    /// The whole upload is in the destination, renamed on collision.
    Received {
        /// The transfer's id.
        id: u64,
        /// The top-level paths written.
        paths: Vec<PathBuf>,
    },
    /// The upload failed and its staging directory was removed.
    Failed {
        /// The transfer's id.
        id: u64,
        /// Why it failed.
        reason: String,
    },
}

/// A bound receiver, before [`Receiver::run`].
pub struct Receiver {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    options: Arc<Options>,
    config: Arc<Config>,
    events: mpsc::Sender<ReceiverEvent>,
    ids: Arc<AtomicU64>,
    permits: Arc<Semaphore>,
    budget: Arc<Budget>,
    stats: Arc<Stats>,
}

impl Receiver {
    /// Binds `addr` and loads `identity`. Call [`crate::install_provider`]
    /// first.
    pub async fn bind(
        addr: SocketAddrV6,
        identity: &Identity,
        options: Options,
    ) -> io::Result<(Self, mpsc::Receiver<ReceiverEvent>)> {
        crate::install_provider();
        let listener = TcpListener::bind(addr).await?;
        let acceptor = TlsAcceptor::from(tls::server_config(identity)?);
        let max = options.max_connections.max(1);
        let (events, rx) = mpsc::channel(64);
        let config = Arc::new(options.config.clone());
        let budget = match options.budget.clone() {
            Some(budget) => budget,
            None => Budget::for_destination(
                &options.destination,
                config.limits.extract.max_total,
                SAFETY_MARGIN,
            )?,
        };
        Ok((
            Receiver {
                listener,
                acceptor,
                options: Arc::new(options),
                config,
                events,
                ids: Arc::new(AtomicU64::new(1)),
                permits: Arc::new(Semaphore::new(max)),
                budget,
                stats: Arc::default(),
            },
            rx,
        ))
    }

    /// The address actually bound, useful when port `0` was requested.
    pub fn local_addr(&self) -> io::Result<SocketAddrV6> {
        match self.listener.local_addr()? {
            std::net::SocketAddr::V6(addr) => Ok(addr),
            std::net::SocketAddr::V4(_) => Err(io::Error::other("not IPv6")),
        }
    }

    /// Serves until the event receiver is dropped.
    pub async fn run(self) -> RunSummary {
        let (_keep_alive, cancel) = watch::channel(false);
        self.run_until(cancel).await
    }

    /// Serves until the event receiver is dropped or `cancel` becomes `true`.
    /// Stops accepting, signals every connection task, waits up to
    /// [`SHUTDOWN_DEADLINE`] for them and then aborts the rest; a cancelled
    /// upload's staging directory is removed when its future is dropped.
    pub async fn run_until(self, mut cancel: watch::Receiver<bool>) -> RunSummary {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut cancel_open = true;
        let mut accepting = true;
        while accepting {
            tokio::select! {
                accepted = self.listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        // Out of descriptors: back off rather than spin.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let std::net::SocketAddr::V6(peer) = peer else {
                        continue;
                    };
                    let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                        // Too many connections: drop this one rather than queue it.
                        continue;
                    };
                    let task = Task {
                        acceptor: self.acceptor.clone(),
                        options: self.options.clone(),
                        config: self.config.clone(),
                        events: self.events.clone(),
                        ids: self.ids.clone(),
                        budget: self.budget.clone(),
                        stats: self.stats.clone(),
                        peer,
                        shutdown: shutdown_rx.clone(),
                    };
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(e) = task.run(stream).await
                            && std::env::var_os("AWDL_AIRDROP_DEBUG").is_some()
                        {
                            eprintln!("connection from {peer} ended: {e}");
                        }
                    });
                }
                () = self.events.closed() => accepting = false,
                changed = cancel.changed(), if cancel_open => {
                    match changed {
                        Ok(()) if *cancel.borrow() => accepting = false,
                        Ok(()) => {}
                        Err(_) => cancel_open = false,
                    }
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(e)) = joined
                        && std::env::var_os("AWDL_AIRDROP_DEBUG").is_some()
                    {
                        eprintln!("connection task failed: {e}");
                    }
                }
            }
        }

        // Stop accepting and close the listening socket before waiting.
        drop(self.listener);
        let _ = shutdown_tx.send(true);
        let deadline = Instant::now() + SHUTDOWN_DEADLINE;
        loop {
            if tasks.is_empty() {
                break;
            }
            match timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(Err(e))) => {
                    self.stats.failed();
                    if std::env::var_os("AWDL_AIRDROP_DEBUG").is_some() {
                        eprintln!("connection task failed during shutdown: {e}");
                    }
                }
                Ok(Some(Ok(()))) => {}
                Ok(None) => break,
                Err(_) => {
                    // Bounded deadline expired: abort the stragglers. Dropping
                    // their futures drops their staging directories.
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    break;
                }
            }
        }
        self.stats.summary()
    }
}

/// One accepted `/Ask`: exactly the listed destinations and sizes.
#[derive(Debug, Default)]
struct Accepted {
    /// Regular files whose final extracted path and declared size are known.
    files: BTreeMap<RelPath, Option<u64>>,
    /// Listed directories. Their contents are allowed but sizes are not
    /// known from the `/Ask`.
    dirs: Vec<RelPath>,
    /// Sum of the known regular-file sizes, `None` when anything is unknown.
    total: Option<u64>,
    /// A directory or a file without a size makes the transfer unbounded, so
    /// it reserves the whole budget.
    unbounded: bool,
}

impl Accepted {
    fn new(ask: &AskRequest, max_entries: u32, limit: u64) -> Result<Self, String> {
        let mut accepted = Accepted {
            total: Some(0),
            ..Accepted::default()
        };
        let Offer::Files(files) = &ask.offer else {
            // A URL share has no upload. Nothing to write.
            return Ok(accepted);
        };
        if files.len() > max_entries as usize {
            return Err(format!(
                "{} files exceeds the {max_entries}-entry limit",
                files.len()
            ));
        }
        for file in files {
            Self::add(&mut accepted, file, limit)?;
        }
        Ok(accepted)
    }

    fn add(&mut self, file: &AskFile, limit: u64) -> Result<(), String> {
        let name = RelPath::file_name(&file.name)
            .map_err(|_| format!("unsafe file name {:?}", file.name))?;
        check_path(&name)?;
        let path = RelPath::parse(&file.bom_path)
            .map_err(|_| format!("unsafe archive path {:?}", file.bom_path))?;
        check_path(&path)?;
        if file.is_directory {
            if path != name {
                return Err(format!(
                    "directory {:?} has a different archive path {:?}",
                    file.name, file.bom_path
                ));
            }
            if self.files.contains_key(&path) || self.dirs.contains(&path) {
                return Err(format!("duplicate destination {:?}", file.name));
            }
            self.dirs.push(path);
            self.total = None;
            self.unbounded = true;
            return Ok(());
        }
        let destination = if path == name {
            path
        } else if path.components().len() == 2 && path.last() == name.last() {
            // Photos wraps each file in its own directory; upstream flattens it.
            name
        } else {
            return Err(format!(
                "file name {:?} does not match archive path {:?}",
                file.name, file.bom_path
            ));
        };
        if self.files.contains_key(&destination) || self.dirs.contains(&destination) {
            return Err(format!("duplicate destination {:?}", file.name));
        }
        match file.size {
            Some(size) => {
                if size > limit {
                    return Err(format!(
                        "{:?} is {size} bytes, over the {limit}-byte storage budget",
                        file.name
                    ));
                }
                if let Some(total) = &mut self.total {
                    *total = total
                        .checked_add(size)
                        .filter(|total| *total <= limit)
                        .ok_or_else(|| {
                            format!("the offer exceeds the {limit}-byte storage budget")
                        })?;
                }
            }
            None => {
                self.total = None;
                self.unbounded = true;
            }
        }
        self.files.insert(destination, file.size);
        Ok(())
    }

    /// Bytes to reserve for this transfer: its known file total, or the whole
    /// budget when a directory or an unknown size prevents a bound.
    fn reservation(&self, limit: u64) -> u64 {
        match self.total {
            Some(total) if !self.unbounded => total.saturating_add(RESERVE_SLACK).min(limit),
            _ => limit,
        }
    }

    fn permits_dir(&self, path: &RelPath) -> bool {
        self.dirs
            .iter()
            .any(|dir| path == dir || path.starts_with(dir))
    }

    /// The first regular file the `/Ask` listed that the upload has not
    /// created, if any.
    fn missing_file<'a>(&'a self, seen: &BTreeSet<RelPath>) -> Option<&'a RelPath> {
        self.files.keys().find(|path| !seen.contains(*path))
    }

    /// `Some(expected size)` for an allowed file, `None` if it wasn't listed.
    fn expected_file(&self, path: &RelPath) -> Option<Option<u64>> {
        if let Some(size) = self.files.get(path) {
            return Some(*size);
        }
        if self.dirs.iter().any(|dir| path.starts_with(dir)) {
            return Some(None);
        }
        None
    }
}

fn check_path(path: &RelPath) -> Result<(), String> {
    let text = path.to_string();
    if text.len() > crate::staging::MAX_PATH_BYTES
        || path
            .components()
            .iter()
            .any(|part| part.len() > crate::staging::MAX_COMPONENT_BYTES)
    {
        return Err(format!("path too long: {text:?}"));
    }
    Ok(())
}

struct CurrentFile {
    path: String,
    bytes: u64,
    /// The size the `/Ask` declared, when it declared one.
    expected: Option<u64>,
    hash: Sha256,
}

struct Task {
    acceptor: TlsAcceptor,
    options: Arc<Options>,
    config: Arc<Config>,
    events: mpsc::Sender<ReceiverEvent>,
    ids: Arc<AtomicU64>,
    budget: Arc<Budget>,
    stats: Arc<Stats>,
    peer: SocketAddrV6,
    shutdown: watch::Receiver<bool>,
}

impl Task {
    async fn run(mut self, stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let mut tls = timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(stream))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let mut conn = Connection::new(self.config.clone());
        let mut buf = vec![0; 64 << 10];
        let mut timer: Option<Instant> = None;
        let idle_timeout = self.options.idle_timeout;
        let mut idle = Instant::now() + idle_timeout;
        let mut answer: Option<oneshot::Receiver<Answer>> = None;
        let mut accepted: Option<Accepted> = None;
        let mut staging: Option<Staging> = None;
        let mut reservation: Option<Reservation> = None;
        let mut current: Option<CurrentFile> = None;
        let mut seen_files: BTreeSet<RelPath> = BTreeSet::new();
        let mut expected: Option<u64> = None;
        let mut received = 0u64;
        let mut last_report = Instant::now();
        let mut id = 0u64;
        let mut eof = false;
        let mut shutdown_open = true;
        // Upload bytes in the current rate window, and when it ends.
        let mut window = (0u64, Instant::now() + RATE_WINDOW);

        loop {
            while let Some(event) = conn.poll() {
                match event {
                    Event::Transmit(bytes) => {
                        // Flushed: tokio-rustls may hold a record back when
                        // the socket is busy, and the peer would wait.
                        tls.write_all(&bytes).await?;
                        tls.flush().await?;
                    }
                    Event::SetTimer(after) => timer = after.map(|d| Instant::now() + d),
                    Event::Discovered(request) => {
                        let _ = self.events.try_send(ReceiverEvent::Discovered {
                            peer: self.peer,
                            request,
                        });
                    }
                    Event::Ask(ask) => {
                        id = self.ids.fetch_add(1, Ordering::Relaxed);
                        let checked = Accepted::new(
                            &ask,
                            self.config.limits.extract.max_entries,
                            self.budget.limit(),
                        );
                        let accepted_new = match checked {
                            Ok(accepted) => accepted,
                            Err(reason) => {
                                // Refuse before showing a request we cannot
                                // authorize exactly.
                                conn.decline();
                                self.stats.failed();
                                let _ = self
                                    .events
                                    .send(ReceiverEvent::Failed {
                                        id,
                                        reason: format!("refused /Ask: {reason}"),
                                    })
                                    .await;
                                continue;
                            }
                        };
                        expected = accepted_new.total;
                        accepted = Some(accepted_new);
                        let (reply, rx) = oneshot::channel();
                        answer = Some(rx);
                        let request = Request {
                            id,
                            peer: self.peer,
                            ask,
                            offered: expected,
                            reply,
                        };
                        // If nobody is listening the request is dropped and
                        // the connection answers itself with a decline.
                        let _ = self.events.send(ReceiverEvent::Request(request)).await;
                    }
                    Event::AskWithdrawn => {
                        answer = None;
                        accepted = None;
                        expected = None;
                        let _ = self.events.try_send(ReceiverEvent::Withdrawn { id });
                    }
                    Event::Urls(urls) => {
                        let _ = self.events.send(ReceiverEvent::Urls { id, urls }).await;
                    }
                    Event::UploadStarted => {
                        let Some(offer) = accepted.as_ref() else {
                            return self
                                .fail_status(
                                    &mut tls,
                                    id,
                                    400,
                                    "upload without an accepted request",
                                )
                                .await;
                        };
                        let want = offer.reservation(self.budget.limit());
                        // The compressed body is bounded by upstream
                        // `max_upload_body` (`BodyDecoder`); this reservation
                        // covers the uncompressed bytes that will land on
                        // disk, which is what the shared budget protects.
                        match self.budget.try_reserve(want) {
                            Some(held) => reservation = Some(held),
                            None => {
                                return self
                                    .fail_status(&mut tls, id, 503, "storage budget exhausted")
                                    .await;
                            }
                        }
                        match Staging::new(&self.options.destination).await {
                            Ok(s) => {
                                staging = Some(s);
                                seen_files.clear();
                                received = 0;
                                last_report = Instant::now();
                                window = (0, Instant::now() + RATE_WINDOW);
                            }
                            Err(e) => {
                                drop(reservation.take());
                                return self.fail(&mut tls, id, e).await;
                            }
                        }
                    }
                    Event::CreateDir(path) => {
                        if !accepted.as_ref().is_some_and(|a| a.permits_dir(&path)) {
                            return self
                                .fail_status(&mut tls, id, 400, "unlisted directory")
                                .await;
                        }
                        if let Err(e) = staging.as_mut().unwrap().create_dir(&path).await {
                            return self.fail(&mut tls, id, e).await;
                        }
                    }
                    Event::CreateFile(path) => {
                        let expected_size = match accepted
                            .as_ref()
                            .and_then(|a| a.expected_file(&path))
                        {
                            Some(size) => size,
                            None => {
                                return self.fail_status(&mut tls, id, 400, "unlisted file").await;
                            }
                        };
                        let display = path.to_string();
                        if let Err(e) = staging.as_mut().unwrap().create_file(&path).await {
                            return self.fail(&mut tls, id, e).await;
                        }
                        seen_files.insert(path.clone());
                        current = Some(CurrentFile {
                            path: display,
                            bytes: 0,
                            expected: expected_size,
                            hash: Sha256::new(),
                        });
                    }
                    Event::Data(data) => {
                        if let Err(e) = staging.as_mut().unwrap().write(&data).await {
                            return self.fail(&mut tls, id, e).await;
                        }
                        received = received.saturating_add(data.len() as u64);
                        if let Some(file) = &mut current {
                            file.hash.update(&data);
                            file.bytes = file.bytes.saturating_add(data.len() as u64);
                            if let Some(expected) = file.expected
                                && file.bytes > expected
                            {
                                let e = io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "{:?} exceeded the {} bytes the /Ask listed",
                                        file.path, expected
                                    ),
                                );
                                return self.fail(&mut tls, id, e).await;
                            }
                        }
                        if last_report.elapsed() >= REPORT_EVERY {
                            last_report = Instant::now();
                            let _ = self.events.try_send(ReceiverEvent::Progress {
                                id,
                                received,
                                total: expected,
                            });
                        }
                    }
                    Event::EndFile => {
                        let too_short = current.as_ref().and_then(|file| {
                            file.expected
                                .filter(|expected| file.bytes != *expected)
                                .map(|expected| (file.path.clone(), file.bytes, expected))
                        });
                        if let Some((path, got, wanted)) = too_short {
                            let e = io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{path:?} is {got} bytes; the /Ask listed {wanted}"),
                            );
                            return self.fail(&mut tls, id, e).await;
                        }
                        if let Err(e) = staging.as_mut().unwrap().end_file().await {
                            return self.fail(&mut tls, id, e).await;
                        }
                        if let Some(file) = current.take() {
                            let sha256 = format!("{:x}", file.hash.finalize());
                            let _ = self
                                .events
                                .send(ReceiverEvent::File {
                                    id,
                                    path: file.path,
                                    bytes: file.bytes,
                                    sha256,
                                })
                                .await;
                        }
                    }
                    Event::UploadComplete => {
                        if let Some(missing) = accepted
                            .as_ref()
                            .and_then(|offer| offer.missing_file(&seen_files))
                        {
                            let e = io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "the /Ask listed {missing} but the archive did not contain it"
                                ),
                            );
                            return self.fail(&mut tls, id, e).await;
                        }
                        let result = staging.take().unwrap().finish().await;
                        // The bytes are on disk under the destination now, so
                        // statvfs sees them; release the claim either way.
                        drop(reservation.take());
                        accepted = None;
                        current = None;
                        expected = None;
                        seen_files.clear();
                        received = 0;
                        conn.finish_upload(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
                        let event = match result {
                            Ok(paths) => {
                                self.stats.completed();
                                ReceiverEvent::Received { id, paths }
                            }
                            Err(e) => {
                                self.stats.failed();
                                ReceiverEvent::Failed {
                                    id,
                                    reason: e.to_string(),
                                }
                            }
                        };
                        let _ = self.events.send(event).await;
                    }
                    Event::UploadFailed(reason) => {
                        // Dropping staging removes it and everything in it.
                        drop(staging.take());
                        drop(reservation.take());
                        accepted = None;
                        current = None;
                        expected = None;
                        seen_files.clear();
                        received = 0;
                        self.stats.failed();
                        let _ = self.events.send(ReceiverEvent::Failed { id, reason }).await;
                    }
                    Event::Close => {
                        // Anything still in staging is incomplete: drop it.
                        seen_files.clear();
                        drop(staging.take());
                        drop(reservation.take());
                        let _ = tls.shutdown().await;
                        return Ok(());
                    }
                }
            }

            let prompting = answer.is_some();
            tokio::select! {
                read = tls.read(&mut buf), if !eof => {
                    match read {
                        Ok(0) => {
                            eof = true;
                            conn.receive_eof();
                        }
                        Ok(n) => {
                            let now = Instant::now();
                            idle = now + idle_timeout;
                            if staging.is_some() {
                                window.0 += n as u64;
                                if now >= window.1 {
                                    if window.0 < MIN_UPLOAD_BYTES {
                                        let e = io::Error::new(
                                            io::ErrorKind::TimedOut,
                                            "upload too slow",
                                        );
                                        return self.fail(&mut tls, id, e).await;
                                    }
                                    window = (0, now + RATE_WINDOW);
                                }
                            }
                            conn.receive(&buf[..n]);
                        }
                        Err(e) => {
                            if prompting {
                                let _ = self
                                    .events
                                    .try_send(ReceiverEvent::Withdrawn { id });
                            } else if staging.is_some() || accepted.is_some() {
                                self.stats.failed();
                                let _ = self
                                    .events
                                    .send(ReceiverEvent::Failed {
                                        id,
                                        reason: e.to_string(),
                                    })
                                    .await;
                            }
                            return Err(e);
                        }
                    }
                }
                () = sleep_until(timer.unwrap_or(idle)), if timer.is_some() => {
                    timer = None;
                    if answer.take().is_some() {
                        accepted = None;
                        expected = None;
                        let _ = self
                            .events
                            .try_send(ReceiverEvent::Withdrawn { id });
                    }
                    conn.timeout();
                }
                () = sleep_until(idle), if !prompting && timer.is_none() => {
                    if staging.is_some() || accepted.is_some() {
                        self.stats.failed();
                        let _ = self
                            .events
                            .send(ReceiverEvent::Failed {
                                id,
                                reason: "connection idle".into(),
                            })
                            .await;
                    }
                    return Err(io::ErrorKind::TimedOut.into());
                }
                reply = async { answer.as_mut().unwrap().await }, if prompting => {
                    answer = None;
                    // A dropped request is a decline.
                    let reply = reply.unwrap_or(Answer::Decline);
                    if reply == Answer::Decline {
                        accepted = None;
                        expected = None;
                    }
                    conn.answer(reply);
                    // The prompt's time doesn't count: the sender gets the
                    // whole idle time for its `/Upload`.
                    idle = Instant::now() + idle_timeout;
                }
                changed = self.shutdown.changed(), if shutdown_open => {
                    match changed {
                        Ok(()) if *self.shutdown.borrow() => {
                            if staging.is_some() {
                                self.stats.failed();
                            }
                            return Err(io::Error::other("cancelled"));
                        }
                        Ok(()) => {}
                        Err(_) => shutdown_open = false,
                    }
                }
            }
        }
    }

    async fn fail<S: AsyncWriteExt + Unpin>(
        &self,
        tls: &mut S,
        id: u64,
        e: io::Error,
    ) -> io::Result<()> {
        self.fail_status(tls, id, 500, e.to_string()).await
    }

    async fn fail_status<S: AsyncWriteExt + Unpin>(
        &self,
        tls: &mut S,
        id: u64,
        status: u16,
        reason: impl Into<String>,
    ) -> io::Result<()> {
        let reason = reason.into();
        let _ = tls
            .write_all(&http::response(status, &[("Connection", "close")], b""))
            .await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
        self.stats.failed();
        let _ = self
            .events
            .send(ReceiverEvent::Failed {
                id,
                reason: reason.clone(),
            })
            .await;
        Err(io::Error::other(reason))
    }
}

/// Creates `dir` if needed.
pub fn prepare_destination(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use owly_airdrop::proto::messages::AskFile;

    fn ask(sizes: &[Option<u64>]) -> AskRequest {
        AskRequest {
            transfer_id: None,
            transfer_type: None,
            sender_computer_name: "Mac".into(),
            sender_model_name: "Mac".into(),
            sender_id: "001122334455".into(),
            bundle_id: "com.apple.finder".into(),
            sender_record: None,
            file_icon: None,
            offer: Offer::Files(
                sizes
                    .iter()
                    .enumerate()
                    .map(|(n, size)| AskFile {
                        name: format!("f{n}"),
                        file_type: "public.data".into(),
                        size: *size,
                        bom_path: format!("./f{n}"),
                        is_directory: false,
                    })
                    .collect(),
            ),
            described: String::new(),
        }
    }

    #[test]
    fn accepted_needs_every_size_for_a_known_total() {
        let all = Accepted::new(&ask(&[Some(1), Some(2)]), 10, 100).unwrap();
        assert_eq!(all.total, Some(3));
        assert_eq!(
            all.reservation(100),
            (3 + RESERVE_SLACK).min(100),
            "the slack is capped by the budget"
        );
        let some = Accepted::new(&ask(&[Some(1), None]), 10, 100).unwrap();
        assert_eq!(some.total, None);
        assert!(some.unbounded);
        assert_eq!(some.reservation(100), 100);
    }

    #[test]
    fn accepted_reports_a_file_the_archive_omits() {
        let accepted = Accepted::new(&ask(&[Some(1), Some(2)]), 10, 100).unwrap();
        let mut seen = BTreeSet::new();
        seen.insert(RelPath::file_name("f0").unwrap());
        assert_eq!(
            accepted.missing_file(&seen),
            Some(&RelPath::file_name("f1").unwrap())
        );
        seen.insert(RelPath::file_name("f1").unwrap());
        assert_eq!(accepted.missing_file(&seen), None);
    }

    #[test]
    fn accepted_refuses_duplicates_and_unsafe_names() {
        let mut duplicate = ask(&[Some(1)]);
        if let Offer::Files(files) = &mut duplicate.offer {
            files.push(files[0].clone());
        }
        assert!(Accepted::new(&duplicate, 10, 100).is_err());

        let mut unsafe_name = ask(&[Some(1)]);
        if let Offer::Files(files) = &mut unsafe_name.offer {
            files[0].name = "../x".into();
            files[0].bom_path = "../x".into();
        }
        assert!(Accepted::new(&unsafe_name, 10, 100).is_err());

        let mut over = ask(&[Some(101)]);
        if let Offer::Files(files) = &mut over.offer {
            files[0].size = Some(101);
        }
        assert!(Accepted::new(&over, 10, 100).is_err());
    }

    #[test]
    fn accepted_maps_wrapped_photos_to_their_file_name() {
        let mut wrapped = ask(&[Some(7)]);
        if let Offer::Files(files) = &mut wrapped.offer {
            files[0].bom_path = "./wrapper/f0".into();
        }
        let accepted = Accepted::new(&wrapped, 10, 100).unwrap();
        let expected = RelPath::file_name("f0").unwrap();
        assert_eq!(accepted.expected_file(&expected), Some(Some(7)));
        assert_eq!(
            accepted.expected_file(&RelPath::parse("other").unwrap()),
            None
        );
    }

    #[test]
    fn accepted_allows_listed_directories_but_keeps_sizes_unknown() {
        let mut directory = ask(&[]);
        directory.offer = Offer::Files(vec![AskFile {
            name: "folder".into(),
            file_type: "public.folder".into(),
            size: None,
            bom_path: "./folder".into(),
            is_directory: true,
        }]);
        let accepted = Accepted::new(&directory, 10, 100).unwrap();
        assert!(accepted.permits_dir(&RelPath::parse("folder").unwrap()));
        assert!(accepted.permits_dir(&RelPath::parse("folder/deep").unwrap()));
        assert_eq!(
            accepted.expected_file(&RelPath::parse("folder/deep/file").unwrap()),
            Some(None)
        );
        assert_eq!(accepted.reservation(100), 100);
    }
}
