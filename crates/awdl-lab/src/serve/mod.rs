//! `awdl-lab serve --stdio`: the Android app's privileged backend.
//!
//! The UI process is never root. It starts this backend as `su -c ... --
//! stdio` and talks over the child's stdin/stdout only: no listening socket,
//! no Binder service, no other local endpoint. Every request is one JSON
//! object on one line; every request is answered. Commands are a fixed set
//! ([`protocol::ClientMsg`]) and carry no shell strings and no paths.
//!
//! The session owns Android Wi-Fi (off), `con_mode=4`, the monitor interface
//! and the TAP `awdl0`. It stops on `session_stop`, stdin EOF (the app died)
//! and SIGTERM/SIGINT, and restores Wi-Fi and `con_mode=0` each time.
//!
//! Protocol output is written to a duplicate of the original stdout; file
//! descriptor 1 is redirected to stderr so no library's `println!` can
//! corrupt the protocol.

mod device;
pub mod protocol;

use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use awdl_airdrop::addr;
use awdl_airdrop::consent;
use awdl_airdrop::receiver::{self, Options as ReceiverOptions, Receiver, ReceiverEvent, Request};
use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::messages::Offer;
use owly_airdrop::proto::receiver::Config as ReceiverConfig;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use device::{DeviceSession, SessionBackend, Started};
use protocol::{ClientMsg, Config, MAX_LINE, ProtocolError};

/// The AirDrop receiver port (Apple's 8770).
const AIRDROP_PORT: u16 = 8770;
/// The service a receiver publishes; the browse command looks for it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const AIRDROP_SERVICE: &str = "_airdrop._tcp";
/// The largest upload planned, before free-space clamping.
const MAX_RECEIVE_BYTES: u64 = 4 << 30;
/// Keep this much of the destination filesystem free.
const RESERVE_BYTES: u64 = 64 << 20;
/// Recent errors kept for diagnostics.
const ERROR_LINES: usize = 20;

/// Creates the backend for `root` and runs it until EOF or a signal.
pub fn run(root: &Path, ifname: &str) -> Result<(), String> {
    let model = device_model();
    let config = Config::new(root, ifname, &model)?;
    let stdout = redirect_stdout()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("awdl-serve")
        .build()
        .map_err(|e| format!("tokio: {e}"))?;
    runtime.block_on(async move {
        let server = Server::new(config, DeviceSession::new(ifname.to_string()));
        server.run_stdio(stdout).await
    })
}

/// The app's model name, shown to AirDrop peers. Read-only and fixed-argv.
fn device_model() -> String {
    for (program, args) in [
        ("getprop", &["ro.product.model"][..]),
        ("getprop", &["ro.product.device"][..]),
    ] {
        if let Ok(output) = std::process::Command::new(program).args(args).output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !text.is_empty() {
                return text;
            }
        }
    }
    "Android".into()
}

/// Duplicates stdout for the protocol and points fd 1 at stderr, so stray
/// `println!`s from any component become diagnostics rather than corrupt
/// JSON.
fn redirect_stdout() -> Result<std::fs::File, String> {
    use std::os::fd::{FromRawFd, OwnedFd};

    // SAFETY: dup(2) creates a new descriptor; the value is checked before
    // it is wrapped in an owner.
    let fd = unsafe { libc::dup(1) };
    if fd < 0 {
        return Err(format!("dup stdout: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: fd is a fresh descriptor and OwnedFd takes ownership of it.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: 1 and 2 are valid open descriptors for this process; dup2
    // atomically makes 1 a copy of 2.
    if unsafe { libc::dup2(2, 1) } < 0 {
        return Err(format!("dup2 stdout: {}", std::io::Error::last_os_error()));
    }
    Ok(std::fs::File::from(owned))
}

/// What the protocol loop is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Stopped,
    Starting,
    Sharing { freq: u32, ifname: String },
}

/// A receive listener and its translation task.
struct ActiveReceiver {
    cancel: watch::Sender<bool>,
    run: tokio::task::JoinHandle<awdl_airdrop::receiver::RunSummary>,
    forward: tokio::task::JoinHandle<()>,
    mdns_stop: Arc<AtomicBool>,
    mdns: Option<std::thread::JoinHandle<()>>,
    addr: String,
}

impl ActiveReceiver {
    fn stop(mut self) {
        let _ = self.cancel.send(true);
        self.run.abort();
        self.forward.abort();
        // Withdraw the _airdrop._tcp records before the session goes away.
        self.mdns_stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.mdns.take() {
            let _ = thread.join();
        }
    }
}

/// Events the receiver/session push into the protocol loop.
enum ServerEvent {
    Discovered {
        peer: String,
        sender: String,
    },
    Request(Box<Request>),
    Withdrawn {
        id: u64,
    },
    Urls {
        id: u64,
        urls: Vec<String>,
    },
    Progress {
        id: u64,
        received: u64,
        total: Option<u64>,
    },
    File {
        id: u64,
        path: String,
        bytes: u64,
        sha256: String,
    },
    Received {
        id: u64,
        paths: Vec<PathBuf>,
    },
    Failed {
        id: u64,
        reason: String,
    },
    ReceiverEnded {
        reason: Option<String>,
    },
}

/// Counters and recent errors for the diagnostics screen.
#[derive(Debug, Default)]
struct Counters {
    commands: u64,
    rejected: u64,
    sessions: u64,
    browses: u64,
    requests: u64,
    accepted: u64,
    declined: u64,
    bytes_received: u64,
    transfers_done: u64,
    transfers_failed: u64,
    cancelled: u64,
}

/// A reply: `Ok` is the result object, `Err` a stable code and detail.
type Answer = Result<Value, (&'static str, String)>;

struct Server<B: SessionBackend> {
    config: Config,
    backend: B,
    state: State,
    receiver: Option<ActiveReceiver>,
    pending: HashMap<u64, Request>,
    /// Files reported for each active transfer, for the `done` event.
    files: HashMap<u64, Vec<Value>>,
    counters: Counters,
    last_errors: VecDeque<String>,
    started: Option<Instant>,
    events_tx: mpsc::UnboundedSender<ServerEvent>,
    events_rx: mpsc::UnboundedReceiver<ServerEvent>,
    session_tx: mpsc::UnboundedSender<Result<(), String>>,
    session_rx: mpsc::UnboundedReceiver<Result<(), String>>,
}

impl<B: SessionBackend + 'static> Server<B> {
    fn new(config: Config, backend: B) -> Server<B> {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let (session_tx, session_rx) = mpsc::unbounded_channel();
        Server {
            config,
            backend,
            state: State::Stopped,
            receiver: None,
            pending: HashMap::new(),
            files: HashMap::new(),
            counters: Counters::default(),
            last_errors: VecDeque::new(),
            started: None,
            events_tx,
            events_rx,
            session_tx,
            session_rx,
        }
    }

    fn recording_error(&mut self, text: impl Into<String>) -> String {
        let text = text.into();
        if self.last_errors.len() == ERROR_LINES {
            self.last_errors.pop_front();
        }
        self.last_errors.push_back(text.clone());
        text
    }

    fn ifname(&self) -> Option<String> {
        match &self.state {
            State::Sharing { ifname, .. } => Some(ifname.clone()),
            _ => None,
        }
    }

    /// The real stdio loop: EOF, SIGTERM and SIGINT all shut down.
    async fn run_stdio(mut self, protocol: std::fs::File) -> Result<(), String> {
        let mut out = Writer::new(tokio::fs::File::from_std(protocol));
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let signals = tokio::spawn(async move {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
            let _ = stop_tx.send(true);
        });
        let result = self.serve(&mut stdin, &mut out, &mut stop_rx).await;
        signals.abort();
        self.shutdown(&mut out).await;
        result
    }

    /// The testable loop: reads lines, merges pushed events, returns at EOF
    /// (or when `stop` turns true).
    async fn serve<R, W>(
        &mut self,
        input: &mut R,
        out: &mut Writer<W>,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<(), String>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            tokio::select! {
                line = next_line(input) => match line {
                    Ok(None) => break,
                    Ok(Some(Ok(line))) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        self.handle_line(&line, out).await?;
                    }
                    Ok(Some(Err(error))) => self.reply_protocol_error(error, out).await?,
                    Err(e) => return Err(format!("stdin: {e}")),
                },
                event = self.events_rx.recv() => {
                    if let Some(event) = event {
                        self.handle_event(event, out).await?;
                    }
                }
                result = self.session_rx.recv() => {
                    if let Some(result) = result {
                        self.session_ended(result, out).await?;
                    }
                }
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_line<W: AsyncWrite + Unpin>(
        &mut self,
        line: &str,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        self.counters.commands += 1;
        let msg = match protocol::parse(line) {
            Ok(msg) => msg,
            Err(error) => {
                self.counters.rejected += 1;
                return self.reply_protocol_error(error, out).await;
            }
        };
        let id = msg.id();
        let answer = match msg {
            ClientMsg::CompatCheck { .. } => self.compat_check().await,
            ClientMsg::SessionStart { freq, .. } => self.session_start(freq, out).await,
            ClientMsg::SessionStop { .. } => self.session_stop(out).await,
            ClientMsg::Browse { seconds, .. } => self.browse(seconds).await,
            ClientMsg::Send { peer, file_ids, .. } => self.send(peer, file_ids).await,
            ClientMsg::ReceiveStart { .. } => self.receive_start(out).await,
            ClientMsg::Answer {
                request_id, accept, ..
            } => self.answer(request_id, accept),
            ClientMsg::Cancel { transfer_id, .. } => self.cancel(transfer_id, out).await,
            ClientMsg::Diagnostics { .. } => self.diagnostics(),
        };
        match answer {
            Ok(result) => self.reply_ok(id, result, out).await,
            Err((code, detail)) => {
                self.counters.rejected += 1;
                self.recording_error(format!("{code}: {detail}"));
                self.reply_err(Some(id), code, &detail, out).await
            }
        }
    }

    async fn compat_check(&mut self) -> Answer {
        let params = [
            "awdl_start_variant",
            "awdl_monitor_local_mac",
            "awdl_node_mac_is_monitor",
            "awdl_vdev_mac_xor",
        ];
        let mut present = Map::new();
        for name in params {
            let path = format!("/sys/module/wlan/parameters/{name}");
            let value = std::fs::read_to_string(&path)
                .ok()
                .map(|v| v.trim().to_string());
            present.insert(name.into(), json!(value));
        }
        let version = std::fs::read_to_string("/proc/version").unwrap_or_default();
        let patch = version.contains("openawdl@awdl-lab");
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let bluetooth = Path::new("/sys/class/bluetooth/hci0").exists();
        Ok(json!({
            "backend": "awdl-lab serve",
            "root": root,
            "kernel_patch": patch,
            "kernel_version": version.trim(),
            "awdl_params": present,
            "model": self.config.model,
            "bluetooth_adapter": bluetooth,
            "warnings": [
                "Root and a patched kernel are required: AWDL monitor TX uses kernel patch 0002.",
                "Android Wi-Fi is turned off while sharing; the phone drops its Wi-Fi network.",
                "Receiving is Everyone mode: a sender's name is not verified."
            ],
        }))
    }

    async fn session_start<W: AsyncWrite + Unpin>(
        &mut self,
        freq: u32,
        out: &mut Writer<W>,
    ) -> Answer {
        if let State::Sharing { freq, ifname } = &self.state {
            return Ok(json!({"state": "sharing", "freq": freq, "ifname": ifname}));
        }
        self.state = State::Starting;
        self.emit_state("starting", None, out)
            .await
            .map_err(|e| ("io", e))?;
        let tx = self.session_tx.clone();
        // The platform steps take seconds (Wi-Fi off, con_mode, monitor
        // creation); let the runtime keep serving the receiver meanwhile.
        let result = tokio::task::block_in_place(|| self.backend.start(freq, tx));
        match result {
            Ok(Started { freq, ifname }) => {
                self.state = State::Sharing {
                    freq,
                    ifname: ifname.clone(),
                };
                self.started = Some(Instant::now());
                self.counters.sessions += 1;
                self.emit_state(
                    "sharing",
                    Some(json!({"freq": freq, "ifname": ifname})),
                    out,
                )
                .await
                .map_err(|e| ("io", e))?;
                Ok(json!({"state": "sharing", "freq": freq, "ifname": ifname}))
            }
            Err(e) => {
                self.state = State::Stopped;
                let e = self.recording_error(e);
                self.emit_state("stopped", Some(json!({"reason": e})), out)
                    .await
                    .map_err(|err| ("io", err))?;
                Err(("session_start_failed", e))
            }
        }
    }

    async fn session_stop<W: AsyncWrite + Unpin>(&mut self, out: &mut Writer<W>) -> Answer {
        let was_sharing = self.ifname().is_some();
        self.stop_sharing().await;
        if was_sharing {
            self.emit_state("stopped", None, out)
                .await
                .map_err(|e| ("io", e))?;
        }
        Ok(json!({"state": "stopped"}))
    }

    async fn stop_sharing(&mut self) {
        if let Some(receiver) = self.receiver.take() {
            receiver.stop();
        }
        self.pending.clear();
        self.files.clear();
        if self.backend.running() {
            let result = tokio::task::block_in_place(|| self.backend.stop());
            if let Err(e) = result {
                self.recording_error(format!("session stop: {e}"));
            }
        }
        self.state = State::Stopped;
        self.started = None;
    }

    async fn browse(&mut self, seconds: u64) -> Answer {
        let Some(ifname) = self.ifname() else {
            return Err(("not_sharing", "start sharing before browsing".into()));
        };
        self.counters.browses += 1;
        browse_platform(ifname, seconds).await
    }

    async fn send(&mut self, peer: String, file_ids: Vec<String>) -> Answer {
        if self.ifname().is_none() {
            return Err(("not_sharing", "start sharing before sending".into()));
        }
        // Validation is real even though the network path is gated below.
        awdl_airdrop::addr::parse(&peer, Some(&self.config.ifname)).map_err(|e| ("bad_peer", e))?;
        for file_id in &file_ids {
            let path = self
                .config
                .resolve_file_id(file_id)
                .map_err(|e| ("bad_file_id", e))?;
            if !path.is_file() {
                return Err((
                    "file_missing",
                    format!("{file_id:?} is not in the app's send directory"),
                ));
            }
        }
        self.recording_error(
            "send_not_available: Android-to-Mac AirDrop send is blocked until the Mac \
             publishes _airdrop._tcp after a BLE wake-up",
        );
        Err((
            "send_not_available",
            "Android-to-Mac AirDrop send is blocked in this build: the Mac opens no AirDrop \
             listener on awdl0 until it hears an AirDrop BLE advertisement. Session, browse \
             and receive are wired; see research/android-app.md."
                .into(),
        ))
    }

    async fn receive_start<W: AsyncWrite + Unpin>(&mut self, out: &mut Writer<W>) -> Answer {
        let Some(ifname) = self.ifname() else {
            return Err((
                "not_sharing",
                "start sharing before receiving (the receiver binds awdl0)".into(),
            ));
        };
        if let Some(receiver) = &self.receiver {
            return Ok(json!({"state": "receiving", "addr": receiver.addr}));
        }
        let scoped = addr::link_local(&ifname).map_err(|e| ("receive_failed", e))?;
        let bind = scoped.socket(AIRDROP_PORT);
        let destination = self.config.receive_dir.clone();
        std::fs::create_dir_all(&destination)
            .map_err(|e| ("receive_failed", format!("{}: {e}", destination.display())))?;
        let max_bytes = match receiver::free_bytes(&destination).ok().flatten() {
            Some(free) if free > RESERVE_BYTES => MAX_RECEIVE_BYTES.min(free - RESERVE_BYTES),
            Some(free) => {
                return Err((
                    "receive_failed",
                    format!("{}: only {free} free bytes", destination.display()),
                ));
            }
            None => MAX_RECEIVE_BYTES,
        };
        let identity = Identity::load_or_generate(&self.config.state_dir).map_err(|e| {
            (
                "receive_failed",
                format!("{}: {e}", self.config.state_dir.display()),
            )
        })?;
        let mut config = ReceiverConfig::new(self.config.model.clone());
        config.model_name = self.config.model.clone();
        config.limits.max_upload_body = max_bytes;
        config.limits.extract.max_total = max_bytes;
        let (receiver, events) =
            Receiver::bind(bind, &identity, ReceiverOptions::new(config, destination))
                .await
                .map_err(|e| ("receive_failed", format!("bind {bind}: {e}")))?;
        let local = receiver
            .local_addr()
            .map_err(|e| ("receive_failed", e.to_string()))?;
        let addr = local.to_string();
        let (cancel, cancel_rx) = watch::channel(false);
        let run = tokio::spawn(receiver.run_until(cancel_rx));
        let forward = tokio::spawn(forward_events(events, self.events_tx.clone()));
        let mdns_stop = Arc::new(AtomicBool::new(false));
        let mdns = spawn_advertisement(&ifname, scoped.ip, Arc::clone(&mdns_stop))
            .map_err(|e| ("receive_failed", e))?;
        self.receiver = Some(ActiveReceiver {
            cancel,
            run,
            forward,
            mdns_stop,
            mdns,
            addr: addr.clone(),
        });
        self.emit_state("receiving", Some(json!({"addr": addr})), out)
            .await
            .map_err(|e| ("io", e))?;
        Ok(json!({
            "state": "receiving",
            "addr": addr,
            "destination": self.config.receive_dir.display().to_string(),
            "max_bytes": max_bytes,
        }))
    }

    fn answer(&mut self, request_id: u64, accept: bool) -> Answer {
        let Some(request) = self.pending.remove(&request_id) else {
            return Err((
                "unknown_request",
                format!("request {request_id} is not pending (withdrawn or answered)"),
            ));
        };
        if accept {
            self.counters.accepted += 1;
            request.accept();
        } else {
            self.counters.declined += 1;
            request.decline();
        }
        Ok(json!({"request_id": request_id, "accepted": accept}))
    }

    async fn cancel<W: AsyncWrite + Unpin>(
        &mut self,
        transfer_id: u64,
        out: &mut Writer<W>,
    ) -> Answer {
        if let Some(request) = self.pending.remove(&transfer_id) {
            request.decline();
            self.counters.cancelled += 1;
            return Ok(json!({"cancelled": "request", "request_id": transfer_id}));
        }
        if let Some(receiver) = self.receiver.take() {
            receiver.stop();
            self.counters.cancelled += 1;
            self.recording_error(format!("transfer {transfer_id} cancelled; receive stopped"));
            out.send(json!({
                "event": "error",
                "transfer_id": transfer_id,
                "message": "cancelled by the user; receive stopped",
            }))
            .await
            .map_err(|e| ("io", e))?;
            self.emit_state("stopped_receiving", None, out)
                .await
                .map_err(|e| ("io", e))?;
            return Ok(json!({"cancelled": "receive", "receiver_stopped": true}));
        }
        Ok(json!({"cancelled": "none", "transfer_id": transfer_id}))
    }

    fn diagnostics(&mut self) -> Answer {
        let state = match &self.state {
            State::Stopped => json!({"state": "stopped"}),
            State::Starting => json!({"state": "starting"}),
            State::Sharing { freq, ifname } => {
                json!({"state": "sharing", "freq": freq, "ifname": ifname})
            }
        };
        Ok(json!({
            "state": state,
            "app_root": self.config.root.display().to_string(),
            "uptime_secs": self.started.map(|t| t.elapsed().as_secs()).unwrap_or(0),
            "receiving": self.receiver.as_ref().map(|r| r.addr.clone()),
            "pending_requests": self.pending.len(),
            "counters": {
                "commands": self.counters.commands,
                "rejected": self.counters.rejected,
                "sessions": self.counters.sessions,
                "browses": self.counters.browses,
                "requests": self.counters.requests,
                "accepted": self.counters.accepted,
                "declined": self.counters.declined,
                "bytes_received": self.counters.bytes_received,
                "transfers_done": self.counters.transfers_done,
                "transfers_failed": self.counters.transfers_failed,
                "cancelled": self.counters.cancelled,
            },
            "last_errors": self.last_errors,
        }))
    }

    async fn handle_event<W: AsyncWrite + Unpin>(
        &mut self,
        event: ServerEvent,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        match event {
            ServerEvent::Discovered { peer, sender } => {
                out.send(json!({
                    "event": "discovered",
                    "peer": peer,
                    "sender": sender,
                }))
                .await
            }
            ServerEvent::Request(request) => {
                let request = *request;
                self.counters.requests += 1;
                let event = request_event(&request);
                self.pending.insert(request.id, request);
                out.send(event).await
            }
            ServerEvent::Withdrawn { id } => {
                if self.pending.remove(&id).is_some() {
                    self.counters.declined += 1;
                }
                out.send(json!({
                    "event": "error",
                    "transfer_id": id,
                    "message": "the sender withdrew the request",
                }))
                .await
            }
            ServerEvent::Urls { id, urls } => {
                out.send(json!({
                    "event": "urls",
                    "transfer_id": id,
                    "urls": urls,
                }))
                .await
            }
            ServerEvent::Progress {
                id,
                received,
                total,
            } => {
                self.counters.bytes_received = self.counters.bytes_received.max(received);
                out.send(json!({
                    "event": "progress",
                    "transfer_id": id,
                    "direction": "receive",
                    "received": received,
                    "total": total,
                }))
                .await
            }
            ServerEvent::File {
                id,
                path,
                bytes,
                sha256,
            } => {
                let name = Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.clone());
                self.files.entry(id).or_default().push(json!({
                    "name": name,
                    "path": path,
                    "bytes": bytes,
                    "sha256": sha256,
                }));
                out.send(json!({
                    "event": "file",
                    "transfer_id": id,
                    "path": path,
                    "bytes": bytes,
                    "sha256": sha256,
                }))
                .await
            }
            ServerEvent::Received { id, paths } => {
                self.counters.transfers_done += 1;
                // Root created the staging tree; the app must be able to
                // delete what it moves over SAF.
                for path in &paths {
                    protocol::hand_over_tree(path, self.config.app_uid, self.config.app_gid);
                }
                let files = self.files.remove(&id).unwrap_or_default();
                let paths: Vec<String> = paths
                    .iter()
                    .map(|path| relative_to(&self.config.receive_dir, path))
                    .collect();
                out.send(json!({
                    "event": "done",
                    "transfer_id": id,
                    "ok": true,
                    "paths": paths,
                    "files": files,
                }))
                .await
            }
            ServerEvent::Failed { id, reason } => {
                self.counters.transfers_failed += 1;
                self.files.remove(&id);
                let reason = self.recording_error(format!("transfer {id}: {reason}"));
                out.send(json!({
                    "event": "error",
                    "transfer_id": id,
                    "message": reason,
                }))
                .await
            }
            ServerEvent::ReceiverEnded { reason } => {
                self.receiver = None;
                if let Some(reason) = reason {
                    self.recording_error(format!("receiver ended: {reason}"));
                }
                self.emit_state("stopped_receiving", None, out).await
            }
        }
    }

    async fn session_ended<W: AsyncWrite + Unpin>(
        &mut self,
        result: Result<(), String>,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        if matches!(self.state, State::Stopped) {
            return Ok(());
        }
        if let Some(receiver) = self.receiver.take() {
            receiver.stop();
        }
        self.pending.clear();
        if self.backend.running() {
            let _ = tokio::task::block_in_place(|| self.backend.stop());
        }
        self.state = State::Stopped;
        self.started = None;
        let reason = match result {
            Ok(()) => "the AWDL session ended".to_string(),
            Err(e) => self.recording_error(format!("session: {e}")),
        };
        self.emit_state("stopped", Some(json!({"reason": reason})), out)
            .await
    }

    async fn reply_ok<W: AsyncWrite + Unpin>(
        &mut self,
        id: u64,
        result: Value,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        out.send(json!({"event": "reply", "id": id, "ok": true, "result": result}))
            .await
    }

    async fn reply_err<W: AsyncWrite + Unpin>(
        &mut self,
        id: Option<u64>,
        code: &'static str,
        detail: &str,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        match id {
            Some(id) => {
                out.send(json!({
                    "event": "reply",
                    "id": id,
                    "ok": false,
                    "error": code,
                    "detail": detail,
                }))
                .await
            }
            None => {
                out.send(json!({
                    "event": "error",
                    "error": code,
                    "message": detail,
                }))
                .await
            }
        }
    }

    async fn reply_protocol_error<W: AsyncWrite + Unpin>(
        &mut self,
        error: ProtocolError,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        self.reply_err(error.id, error.code, &error.message, out)
            .await
    }

    async fn emit_state<W: AsyncWrite + Unpin>(
        &mut self,
        state: &str,
        extra: Option<Value>,
        out: &mut Writer<W>,
    ) -> Result<(), String> {
        let mut value = json!({"event": "state", "state": state});
        if let (Value::Object(map), Some(Value::Object(extra))) = (&mut value, extra) {
            map.extend(extra);
        }
        out.send(value).await
    }

    async fn shutdown<W: AsyncWrite + Unpin>(&mut self, out: &mut Writer<W>) {
        if let Some(receiver) = self.receiver.take() {
            receiver.stop();
        }
        self.pending.clear();
        if self.backend.running() {
            let _ = tokio::task::block_in_place(|| self.backend.stop());
        }
        self.state = State::Stopped;
        let _ = out
            .send(json!({"event": "state", "state": "stopped", "reason": "backend exiting"}))
            .await;
    }
}

/// Maps `awdl_airdrop`'s receiver events into protocol events.
async fn forward_events(
    mut events: mpsc::Receiver<ReceiverEvent>,
    tx: mpsc::UnboundedSender<ServerEvent>,
) {
    while let Some(event) = events.recv().await {
        let mapped = match event {
            ReceiverEvent::Discovered { peer, request } => Some(ServerEvent::Discovered {
                peer: peer.to_string(),
                sender: request.sender_computer_name.unwrap_or_default(),
            }),
            ReceiverEvent::Request(request) => Some(ServerEvent::Request(Box::new(request))),
            ReceiverEvent::Withdrawn { id } => Some(ServerEvent::Withdrawn { id }),
            ReceiverEvent::Urls { id, urls } => Some(ServerEvent::Urls { id, urls }),
            ReceiverEvent::Progress {
                id,
                received,
                total,
            } => Some(ServerEvent::Progress {
                id,
                received,
                total,
            }),
            ReceiverEvent::File {
                id,
                path,
                bytes,
                sha256,
            } => Some(ServerEvent::File {
                id,
                path,
                bytes,
                sha256,
            }),
            ReceiverEvent::Received { id, paths } => Some(ServerEvent::Received { id, paths }),
            ReceiverEvent::Failed { id, reason } => Some(ServerEvent::Failed { id, reason }),
        };
        if let Some(event) = mapped
            && tx.send(event).is_err()
        {
            return;
        }
    }
    let _ = tx.send(ServerEvent::ReceiverEnded { reason: None });
}

/// Browses for AirDrop receivers on the session's link.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn browse_platform(ifname: String, seconds: u64) -> Answer {
    let peers = tokio::task::spawn_blocking(move || {
        // Resolved receivers only (PTR, SRV and a link-local AAAA), keyed by
        // instance so a later update replaces an earlier one.
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut peers = std::collections::BTreeMap::new();
        awdl_mdns::browse(&ifname, AIRDROP_SERVICE, seconds, &cancel, |event| {
            if let awdl_mdns::Event::Receiver(r) = event {
                peers.insert(r.instance.clone(), r);
            }
            true
        })
        .map(|_| peers.into_values().collect::<Vec<_>>())
    })
    .await
    .map_err(|e| ("browse_failed", format!("browse task: {e}")))?
    .map_err(|e| ("browse_failed", e))?;
    Ok(json!({
        "service": AIRDROP_SERVICE,
        "seconds": seconds,
        "peers": peers.iter().map(|peer| json!({
            "instance": peer.instance,
            "host": peer.host,
            "port": peer.port,
            "addr": peer.addr.to_string(),
            "flags": peer.flags,
        })).collect::<Vec<_>>(),
    }))
}

/// mDNS needs nl80211's interface view; the host build only runs tests.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn browse_platform(_ifname: String, _seconds: u64) -> Answer {
    Err(("browse_failed", "mDNS browse needs Linux or Android".into()))
}

/// Publishes `_airdrop._tcp` for as long as the receiver runs. Without it a
/// Mac Finder cannot find the phone even though the TLS listener is bound.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn spawn_advertisement(
    ifname: &str,
    ip: Ipv6Addr,
    stop: Arc<AtomicBool>,
) -> Result<Option<std::thread::JoinHandle<()>>, String> {
    let ifname = ifname.to_string();
    let handle = std::thread::Builder::new()
        .name("awdl-mdns".into())
        .spawn(move || {
            let ad = match crate::mdns::Airdrop::new(
                None,
                None,
                AIRDROP_PORT,
                crate::mdns::DEFAULT_AIRDROP_FLAGS,
                ip,
                &[],
            ) {
                Ok(ad) => crate::mdns::Advertisement::Airdrop(ad),
                Err(e) => {
                    eprintln!("serve: mdns records: {e}");
                    return;
                }
            };
            if let Err(e) = crate::mdns::advertise_until(&ifname, ad, 12 * 3600, &stop) {
                eprintln!("serve: mdns: {e}");
            }
        })
        .map_err(|e| format!("mdns thread: {e}"))?;
    Ok(Some(handle))
}

/// The host build has no mDNS socket; its backend is for protocol tests.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn spawn_advertisement(
    _ifname: &str,
    _ip: Ipv6Addr,
    _stop: Arc<AtomicBool>,
) -> Result<Option<std::thread::JoinHandle<()>>, String> {
    Err("mDNS needs Linux or Android".into())
}

/// The request event: the sender's name is explicitly marked unverified.
fn request_event(request: &Request) -> Value {
    let (files, urls, offered) = match &request.ask.offer {
        Offer::Files(files) => (
            files
                .iter()
                .map(|file| {
                    json!({
                        "name": file.name,
                        "type": file.file_type,
                        "bytes": file.size,
                        "directory": file.is_directory,
                    })
                })
                .collect::<Vec<_>>(),
            Vec::new(),
            request.offered,
        ),
        Offer::Urls(urls) => (Vec::new(), urls.clone(), None),
    };
    json!({
        "event": "request",
        "request_id": request.id,
        "peer": request.peer.to_string(),
        "sender": request.ask.sender_computer_name,
        "model": request.ask.sender_model_name,
        "sender_id": request.ask.sender_id,
        "files": files,
        "urls": urls,
        "offered": offered,
        "sha256": consent::request_sha256(&request.ask),
        "unverified": true,
    })
}

/// Keeps a received path relative to the staging root; anything else is
/// reduced to its file name, so the app never sees a host path it did not
/// choose.
fn relative_to(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
}

/// A capped line reader: an oversized line is drained and reported without
/// ever growing the buffer past [`MAX_LINE`].
async fn next_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<Result<String, ProtocolError>>> {
    use tokio::io::AsyncBufReadExt;

    let mut buf = Vec::new();
    let mut overlong = false;
    loop {
        let data = reader.fill_buf().await?;
        if data.is_empty() {
            return if overlong {
                Ok(Some(Err(ProtocolError::anonymous(
                    "line_too_long",
                    format!("a request line is longer than {MAX_LINE} bytes"),
                ))))
            } else if buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(decode_line(buf)))
            };
        }
        let newline = data.iter().position(|b| *b == b'\n');
        let take = newline.unwrap_or(data.len());
        if !overlong {
            if buf.len() + take > MAX_LINE {
                overlong = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&data[..take]);
            }
        }
        reader.consume(if newline.is_some() { take + 1 } else { take });
        if newline.is_some() {
            return if overlong {
                Ok(Some(Err(ProtocolError::anonymous(
                    "line_too_long",
                    format!("a request line is longer than {MAX_LINE} bytes"),
                ))))
            } else {
                Ok(Some(decode_line(buf)))
            };
        }
    }
}

fn decode_line(mut buf: Vec<u8>) -> Result<String, ProtocolError> {
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map_err(|_| ProtocolError::anonymous("malformed", "a request line is not UTF-8"))
}

struct Writer<W: AsyncWrite + Unpin> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    fn new(inner: W) -> Writer<W> {
        Writer { inner }
    }

    async fn send(&mut self, value: Value) -> Result<(), String> {
        let mut line = serde_json::to_vec(&value).map_err(|e| format!("encode: {e}"))?;
        line.push(b'\n');
        self.inner
            .write_all(&line)
            .await
            .map_err(|e| format!("stdout: {e}"))?;
        self.inner.flush().await.map_err(|e| format!("stdout: {e}"))
    }
}

use tokio::signal::unix::{Signal, SignalKind};

/// Signals are Unix-only; `serve` is already gated to Unix.
fn signal(kind: SignalKind) -> Result<Signal, String> {
    tokio::signal::unix::signal(kind).map_err(|e| format!("signal: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeSession {
        running: bool,
        stops: Arc<AtomicUsize>,
        starts: Arc<AtomicUsize>,
        fail: bool,
    }

    impl FakeSession {
        fn new(fail: bool) -> (FakeSession, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let stops = Arc::new(AtomicUsize::new(0));
            let starts = Arc::new(AtomicUsize::new(0));
            (
                FakeSession {
                    running: false,
                    stops: Arc::clone(&stops),
                    starts: Arc::clone(&starts),
                    fail,
                },
                stops,
                starts,
            )
        }
    }

    impl SessionBackend for FakeSession {
        fn start(
            &mut self,
            freq: u32,
            _ended: mpsc::UnboundedSender<Result<(), String>>,
        ) -> Result<Started, String> {
            if self.fail {
                return Err("no hardware".into());
            }
            self.running = true;
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(Started {
                freq,
                ifname: "awdl0".into(),
            })
        }

        fn stop(&mut self) -> Result<(), String> {
            if self.running {
                self.running = false;
                self.stops.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }

        fn running(&self) -> bool {
            self.running
        }
    }

    fn test_server(
        fail: bool,
    ) -> (
        Server<FakeSession>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tempfile::TempDir,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let config = Config::new(tmp.path(), "awdl0", "Test Phone").unwrap();
        let (session, stops, starts) = FakeSession::new(fail);
        let server = Server::new(config, session);
        (server, stops, starts, tmp)
    }

    async fn drive(server: &mut Server<FakeSession>, input: &str) -> (Vec<Value>, Vec<u8>) {
        let mut reader = tokio::io::BufReader::new(input.as_bytes());
        let mut raw = Vec::new();
        let (_stop_tx, mut stop_rx) = watch::channel(false);
        {
            let mut out = Writer::new(&mut raw);
            server
                .serve(&mut reader, &mut out, &mut stop_rx)
                .await
                .unwrap();
            server.shutdown(&mut out).await;
        }
        let lines = String::from_utf8(raw.clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (lines, raw)
    }

    fn reply(events: &[Value], id: u64) -> &Value {
        events
            .iter()
            .find(|event| event["event"] == "reply" && event["id"] == id)
            .unwrap_or_else(|| panic!("no reply for {id} in {events:?}"))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn eof_stops_a_running_session() {
        let (mut server, stops, starts, _tmp) = test_server(false);
        let (events, _) = drive(
            &mut server,
            "{\"id\":1,\"cmd\":\"session_start\",\"freq\":5745}\n",
        )
        .await;
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(reply(&events, 1)["ok"], true);
        assert_eq!(stops.load(Ordering::SeqCst), 1, "EOF must stop the session");
        assert_eq!(
            events.last().unwrap()["state"],
            "stopped",
            "shutdown emits a final state: {events:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_request_is_answered() {
        let (mut server, _stops, _starts, _tmp) = test_server(false);
        let (events, _) = drive(
            &mut server,
            concat!(
                "{\"id\":1,\"cmd\":\"compat_check\"}\n",
                "{\"id\":2,\"cmd\":\"exec\",\"command\":\"id\"}\n",
                "{\"id\":3,\"cmd\":\"compat_check\",\"path\":\"/etc/passwd\"}\n",
                "{\"id\":4,\"cmd\":\"diagnostics\"}\n",
            ),
        )
        .await;
        assert_eq!(reply(&events, 1)["ok"], true);
        assert_eq!(reply(&events, 2)["error"], "unknown_command");
        assert_eq!(reply(&events, 3)["error"], "unknown_field");
        assert_eq!(reply(&events, 4)["ok"], true);
        assert_eq!(server.counters.rejected, 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malformed_json_is_reported_without_an_id() {
        let (mut server, _stops, _starts, _tmp) = test_server(false);
        let (events, _) = drive(&mut server, "{not json}\n").await;
        assert_eq!(events[0]["event"], "error");
        assert_eq!(events[0]["error"], "malformed");
        assert_eq!(server.counters.rejected, 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversized_lines_are_drained_and_reported() {
        let (mut server, _stops, _starts, _tmp) = test_server(false);
        let long = "x".repeat(MAX_LINE + 1);
        let input = format!("{long}\n{{\"id\":2,\"cmd\":\"compat_check\"}}\n");
        let (events, _) = drive(&mut server, &input).await;
        assert_eq!(events[0]["error"], "line_too_long");
        assert_eq!(reply(&events, 2)["ok"], true, "the next line still parses");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commands_that_need_sharing_say_so() {
        let (mut server, _stops, _starts, _tmp) = test_server(false);
        let (events, _) = drive(
            &mut server,
            concat!(
                "{\"id\":1,\"cmd\":\"browse\"}\n",
                "{\"id\":2,\"cmd\":\"receive_start\"}\n",
                "{\"id\":3,\"cmd\":\"send\",\"peer\":\"fe80::1\",\"file_ids\":[\"a.txt\"]}\n",
            ),
        )
        .await;
        assert_eq!(reply(&events, 1)["error"], "not_sharing");
        assert_eq!(reply(&events, 2)["error"], "not_sharing");
        assert_eq!(reply(&events, 3)["error"], "not_sharing");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_start_is_reported_and_stays_stopped() {
        let (mut server, stops, _starts, _tmp) = test_server(true);
        let (events, _) = drive(
            &mut server,
            "{\"id\":1,\"cmd\":\"session_start\",\"freq\":5745}\n",
        )
        .await;
        assert_eq!(reply(&events, 1)["error"], "session_start_failed");
        assert_eq!(stops.load(Ordering::SeqCst), 0);
        assert_eq!(server.state, State::Stopped);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn send_explains_why_it_is_unavailable() {
        let (mut server, _stops, _starts, _tmp) = test_server(false);
        std::fs::write(server.config.send_dir.join("a.txt"), b"x").unwrap();
        let (events, _) = drive(
            &mut server,
            concat!(
                "{\"id\":1,\"cmd\":\"session_start\",\"freq\":5745}\n",
                "{\"id\":2,\"cmd\":\"send\",\"peer\":\"fe80::1\",\"file_ids\":[\"a.txt\"]}\n",
                "{\"id\":3,\"cmd\":\"send\",\"peer\":\"fe80::1\",\"file_ids\":[\"missing.txt\"]}\n",
            ),
        )
        .await;
        assert_eq!(reply(&events, 2)["error"], "send_not_available");
        assert_eq!(reply(&events, 3)["error"], "file_missing");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn answers_require_a_pending_request() {
        let (mut server, _stops, _starts, _tmp) = test_server(false);
        let (events, _) = drive(
            &mut server,
            "{\"id\":1,\"cmd\":\"answer\",\"request_id\":9,\"accept\":true}\n",
        )
        .await;
        assert_eq!(reply(&events, 1)["error"], "unknown_request");
    }
}
