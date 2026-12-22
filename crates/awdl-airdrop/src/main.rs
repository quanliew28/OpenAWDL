//! `awdl-airdrop`: receive or send files with AirDrop's application
//! protocol over an already-working IPv6 link.

use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::net::SocketAddrV6;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use tokio::io::AsyncBufReadExt;
use tokio::sync::watch;

use awdl_airdrop::addr::{self, ScopedAddr};
use awdl_airdrop::consent::{self, Consent};
use awdl_airdrop::receiver::{self, Options, Receiver, ReceiverEvent, Request};
use awdl_airdrop::sender::{self, ReceiverInfo, SendError, Sent};
use awdl_airdrop::storage::{self, SAFETY_MARGIN};
use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::messages::Offer;
use owly_airdrop::proto::receiver::Config;

/// Delivered.
const EXIT_OK: u8 = 0;
/// The receiver declined the `/Ask`.
const EXIT_DECLINED: u8 = 2;
/// No receiver was found, or it could not be reached.
const EXIT_NOT_FOUND: u8 = 3;
/// The receiver answered with something that is not AirDrop.
const EXIT_PROTOCOL: u8 = 4;
/// Ctrl-C.
const EXIT_CANCELLED: u8 = 5;
/// A phase exceeded `--timeout`.
const EXIT_TIMEOUT: u8 = 6;

const AIRDROP_SERVICE: &str = "_airdrop._tcp";
const DEFAULT_TIMEOUT: u64 = 30;
const DEFAULT_ASK_TIMEOUT: u64 = 120;
const MAX_ASK_TIMEOUT: u64 = 600;
/// A short fresh resolve, used immediately before `/Discover`.
const REFRESH_SECONDS: u64 = 5;
/// One browse round, so a missed multicast answer is retried.
const ROUND_SECONDS: u64 = 2;
/// Rounds without a new instance before a multi-receiver browse settles.
const QUIET_ROUNDS: u8 = 2;

const USAGE: &str = "\
awdl-airdrop: AirDrop /Discover /Ask /Upload over an existing IPv6 link

  awdl-airdrop receive [--iface NAME] [--addr ADDR] [--port N] [--dir DIR]
                       [--name NAME] [--model NAME] [--max-bytes N]
                       [--lab-auto-accept HASH] [--state-dir DIR] [--once]
  awdl-airdrop browse  [--iface NAME] [--seconds N] [--discover] [--timeout N]
  awdl-airdrop send    [--iface NAME] (--peer INSTANCE | --peer-name NAME |
                       --any | --addr ADDR --port N)
                       [--wait-for-peer N] [--timeout N] [--ask-timeout N]
                       [--name NAME] [--gzip] FILE...

ADDR is an IPv6 address, optionally scoped: fe80::1%awdl0. --iface supplies
the scope when ADDR has none, and receive derives its bind address from the
interface's link-local address when --addr is omitted.

browse lists _airdrop._tcp receivers on --iface (default awdl0): instance,
SRV host, scoped address, port and TXT flags. --discover also asks each one
/Discover for its computer name and model.

send resolves with mDNS (PTR -> SRV -> AAAA; the port is the SRV port, never
an assumed 8770) or uses an explicit --addr with its --port. --peer INSTANCE
matches the current mDNS instance label; that label changes on every BLE
wake, so prefer --peer-name NAME, which matches the /Discover
ReceiverComputerName exactly (case-sensitive), or --any, which succeeds only
if exactly one receiver resolves and otherwise lists them and exits 3.
Every receiver seen during --wait-for-peer is resolved and asked /Discover,
and the target is re-resolved again immediately before /Discover. Names are
unauthenticated: --peer-name and --any choose a target, they are not consent
or identity verification.

It sends every FILE in one transfer, printing each SHA-256 before the /Ask.
--wait-for-peer keeps browsing for a receiver for up to N seconds (for the
BLE wake the caller starts separately). --timeout bounds each phase except
the /Ask wait: resolve, connect, /Discover, upload and the upload response.
--ask-timeout bounds the wait for a human to accept on the receiver
(default 120 s, max 600 s); a timeout there is exit 6, while an explicit
decline from the receiver is exit 2.

Exit codes: 0 delivered, 2 declined, 3 receiver not found/unreachable,
4 protocol error, 5 cancelled, 6 timeout.

receive answers /Discover for Everyone mode and asks y/N for every /Ask.
Production receiving is interactive: accepting one request authorizes exactly
the files and sizes it lists, on that one connection. --lab-auto-accept HASH is
a LAB-ONLY switch: it automatically accepts one request whose canonical /Ask
hash (printed at the prompt, over the full file list and sizes) matches, and
declines the rest. It prints a warning and never matches a sender or file name.
--once exits after one transfer: success only if it completed, nonzero if it
was declined, refused or failed.

Defaults: receive port 8770, --dir ., --max-bytes 4G, send --timeout 30 s.
The TLS identity is a self-signed P-256 certificate in the state directory
(XDG_STATE_HOME or ~/.local/state/awdl-airdrop). Ctrl-C or SIGTERM cancels
transfers, removes their staging directories and closes the listener.
";

#[tokio::main]
async fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = match argv.split_first() {
        Some((command, rest)) => match command.as_str() {
            "receive" => Command::Receive(rest.to_vec()),
            "browse" => Command::Browse(rest.to_vec()),
            "send" => Command::Send(rest.to_vec()),
            "-h" | "--help" | "help" => Command::Help,
            other => {
                eprintln!("error: unknown command {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        },
        None => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        Command::Help => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Receive(rest) => receive(&rest).await,
        Command::Browse(rest) => browse(&rest).await,
        Command::Send(rest) => send(&rest).await,
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

enum Command {
    Receive(Vec<String>),
    Browse(Vec<String>),
    Send(Vec<String>),
    Help,
}

struct Opts {
    values: BTreeMap<String, String>,
    flags: BTreeSet<String>,
    rest: Vec<String>,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut flags = BTreeSet::new();
        let mut rest = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if let Some(raw) = arg.strip_prefix("--") {
                let (key, inline) = match raw.split_once('=') {
                    Some((key, value)) => (key, Some(value.to_string())),
                    None => (raw, None),
                };
                match key {
                    "once" | "gzip" | "discover" | "any" | "help" => {
                        if inline.is_some() {
                            return Err(format!("--{key} takes no value"));
                        }
                        flags.insert(key.to_string());
                    }
                    _ => {
                        let value = match inline {
                            Some(value) => value,
                            None => {
                                i += 1;
                                args.get(i)
                                    .ok_or_else(|| format!("--{key} needs a value"))?
                                    .clone()
                            }
                        };
                        if value.is_empty() {
                            return Err(format!("--{key} needs a non-empty value"));
                        }
                        if value.starts_with("--") {
                            return Err(format!(
                                "--{key} needs a value, but the next argument is another option ({value})"
                            ));
                        }
                        values.insert(key.to_string(), value);
                    }
                }
            } else if arg == "-h" {
                flags.insert("help".into());
            } else {
                rest.push(arg.clone());
            }
            i += 1;
        }
        Ok(Opts {
            values,
            flags,
            rest,
        })
    }

    fn value(&mut self, key: &str) -> Result<Option<String>, String> {
        Ok(self.values.remove(key))
    }

    fn flag(&mut self, key: &str) -> bool {
        self.flags.remove(key)
    }

    fn ensure_known(self) -> Result<Self, String> {
        if let Some(key) = self.values.keys().next() {
            return Err(format!("unknown option --{key}"));
        }
        if let Some(key) = self.flags.iter().next() {
            return Err(format!("unknown option --{key}"));
        }
        Ok(self)
    }

    fn ensure_empty(self) -> Result<Self, String> {
        if let Some(extra) = self.rest.first() {
            return Err(format!("unexpected argument {extra:?}"));
        }
        Ok(self)
    }
}

async fn receive(args: &[String]) -> Result<ExitCode, String> {
    let mut opts = Opts::parse(args)?;
    if opts.flag("help") {
        print!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let iface = opts.value("iface")?;
    let addr_text = opts.value("addr")?;
    let port = parse_port(opts.value("port")?, 8770)?;
    let dir = PathBuf::from(opts.value("dir")?.unwrap_or_else(|| ".".into()));
    let name = opts.value("name")?.unwrap_or_else(hostname);
    let model = opts.value("model")?.unwrap_or_else(|| "Linux".into());
    let max_bytes = parse_size(opts.value("max-bytes")?.as_deref().unwrap_or("4G"))?;
    let lab_auto_accept = opts.value("lab-auto-accept")?;
    let state_dir = opts.value("state-dir")?.map(PathBuf::from);
    let once = opts.flag("once");
    let opts = opts.ensure_known()?.ensure_empty()?;
    drop(opts);

    let scoped = match addr_text {
        Some(text) => addr::parse(&text, iface.as_deref())?,
        None => match iface.as_deref() {
            Some(iface) => addr::link_local(iface)?,
            None => return Err("receive needs --addr or --iface".into()),
        },
    };
    let bind = scoped.socket(port);

    awdl_airdrop::receiver::prepare_destination(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    // One shared budget for every concurrent transfer. It is capped by
    // --max-bytes and by the destination's current free space minus a safety
    // margin; reservations are atomic, so two uploads cannot claim the same
    // free bytes.
    let budget = storage::Budget::for_destination(&dir, max_bytes, SAFETY_MARGIN)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let effective = budget.limit();
    let state = match state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };
    let identity =
        Identity::load_or_generate(&state).map_err(|e| format!("{}: {e}", state.display()))?;

    let mut config = Config::new(name.clone());
    config.model_name = model;
    config.limits.max_upload_body = effective;
    config.limits.extract.max_total = effective;
    let ask_timeout = config.ask_timeout;

    let mut options = Options::new(config, dir.clone());
    options.budget = Some(budget);
    let (receiver, mut events) = Receiver::bind(bind, &identity, options)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    let local = receiver.local_addr().map_err(|e| e.to_string())?;

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut cancel_events = cancel_rx.clone();
    let server = tokio::spawn(receiver.run_until(cancel_rx));
    let signal_code = Arc::new(AtomicU8::new(0));
    let signal_tx = cancel_tx.clone();
    let signal_code_task = signal_code.clone();
    let signal = tokio::spawn(async move {
        #[cfg(unix)]
        let code = {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::terminate()) {
                Ok(mut term) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => 130,
                        _ = term.recv() => 143,
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    130
                }
            }
        };
        #[cfg(not(unix))]
        let code = {
            let _ = tokio::signal::ctrl_c().await;
            130
        };
        signal_code_task.store(code, Ordering::Relaxed);
        let _ = signal_tx.send(true);
    });
    println!(
        "receiving as {name:?} on [{}%{}]:{}, saving to {} (budget {} bytes)",
        local.ip(),
        local.scope_id(),
        local.port(),
        dir.display(),
        effective
    );

    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut accept_once = match lab_auto_accept {
        Some(value) => Some(Consent::lab_auto_accept(&value)?),
        None => None,
    };
    if let Some(Consent::LabAutoAccept(hash)) = &accept_once {
        eprintln!(
            "warning: --lab-auto-accept is a LAB-ONLY switch: it will auto-accept exactly \
             the /Ask with hash {hash}; never use it on a real receiver"
        );
    }

    // For --once, success means one transfer completed. A decline, refusal,
    // withdrawal or failure is a nonzero exit.
    let mut completed = false;
    let mut outcome = ExitCode::SUCCESS;
    let mut finished = false;

    loop {
        let event = tokio::select! {
            event = events.recv() => event,
            changed = cancel_events.changed() => {
                if changed.is_ok() && *cancel_events.borrow() {
                    eprintln!("\ncancelling");
                }
                break;
            }
        };
        let Some(event) = event else {
            eprintln!("the receiver stopped");
            outcome = ExitCode::from(1);
            break;
        };
        match event {
            ReceiverEvent::Discovered { peer, request } => {
                eprintln!(
                    "discovered by {peer} (unverified display name {:?}, model {:?})",
                    request.sender_computer_name, request.sender_model_name
                );
            }
            ReceiverEvent::Request(request) => {
                show_request(&request);
                let accepted = match accept_once.as_ref() {
                    Some(consent) => {
                        if consent.accepts(&request.ask) {
                            println!("accepted by --lab-auto-accept (lab only)");
                            true
                        } else {
                            eprintln!("declined: does not match --lab-auto-accept");
                            false
                        }
                    }
                    None => prompt(&mut stdin, ask_timeout).await,
                };
                if accepted {
                    if accept_once.is_some() {
                        accept_once = None;
                    }
                    request.accept();
                } else {
                    request.decline();
                    if once {
                        outcome = ExitCode::from(1);
                        finished = true;
                    }
                }
            }
            ReceiverEvent::Withdrawn { id } => {
                eprintln!("request {id} was withdrawn");
                if once {
                    outcome = ExitCode::from(1);
                    finished = true;
                }
            }
            ReceiverEvent::Urls { id, urls } => {
                eprintln!("transfer {id} offered {} link(s); not opened:", urls.len());
                for url in urls {
                    eprintln!("  {url:?}");
                }
                if once {
                    // A URL share is not a file transfer; --once is not
                    // satisfied and must not report success.
                    outcome = ExitCode::from(1);
                    finished = true;
                }
            }
            ReceiverEvent::Progress {
                received, total, ..
            } => match total {
                Some(total) if total > 0 => {
                    let percent = 100.0 * received as f64 / total as f64;
                    eprint!("\r{received} / {total} bytes ({percent:.1}%)");
                }
                _ => eprint!("\r{received} bytes"),
            },
            ReceiverEvent::File {
                path,
                bytes,
                sha256,
                ..
            } => {
                eprintln!("\nsha256 {sha256}  {path} ({bytes} bytes)");
            }
            ReceiverEvent::Received { id, paths } => {
                eprintln!("transfer {id} saved:");
                for path in &paths {
                    println!("{}", path.display());
                }
                completed = true;
                if once {
                    finished = true;
                }
            }
            ReceiverEvent::Failed { id, reason } => {
                eprintln!("\ntransfer {id} failed: {reason}");
                if once {
                    outcome = ExitCode::from(1);
                    finished = true;
                }
            }
        }
        if finished {
            break;
        }
    }

    let _ = cancel_tx.send(true);
    signal.abort();
    // Keep draining so a connection task blocked on an event send can see the
    // shutdown instead of waiting out the deadline.
    let drain = tokio::spawn(async move { while events.recv().await.is_some() {} });
    let summary = match tokio::time::timeout(Duration::from_secs(8), server).await {
        Ok(Ok(summary)) => summary,
        Ok(Err(e)) => {
            eprintln!("receiver task failed: {e}");
            outcome = ExitCode::from(1);
            receiver::RunSummary::default()
        }
        Err(_) => {
            eprintln!("receiver did not stop in time");
            outcome = ExitCode::from(1);
            receiver::RunSummary::default()
        }
    };
    drain.abort();
    let code = signal_code.load(Ordering::Relaxed);
    if code != 0 {
        outcome = ExitCode::from(code);
    } else if once && !completed {
        outcome = ExitCode::from(1);
    }
    eprintln!(
        "stopped: {} completed, {} failed",
        summary.completed, summary.failed
    );
    Ok(outcome)
}

async fn browse(args: &[String]) -> Result<ExitCode, String> {
    let mut opts = Opts::parse(args)?;
    if opts.flag("help") {
        print!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let iface = opts.value("iface")?.unwrap_or_else(|| "awdl0".to_string());
    let seconds = parse_seconds(opts.value("seconds")?, 10)?;
    let discover = opts.flag("discover");
    let timeout = Duration::from_secs(parse_seconds(opts.value("timeout")?, 5)?);
    let opts = opts.ensure_known()?.ensure_empty()?;
    drop(opts);

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let signal = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = cancel_tx.send(true);
    });

    let index = addr::index(&iface)?;
    let (receivers, summary) = match browse_blocking(&iface, seconds, &mut cancel_rx, true).await {
        Ok(found) => found,
        Err(e) => {
            signal.abort();
            eprintln!("browse: {e}");
            return Ok(ExitCode::from(EXIT_NOT_FOUND));
        }
    };
    if summary.cancelled {
        signal.abort();
        eprintln!("cancelled");
        return Ok(ExitCode::from(EXIT_CANCELLED));
    }
    if receivers.is_empty() {
        signal.abort();
        eprintln!("no {AIRDROP_SERVICE} receivers on {iface} in {seconds}s");
        return Ok(ExitCode::from(EXIT_NOT_FOUND));
    }
    if discover {
        for found in &receivers {
            let scoped = ScopedAddr {
                ip: found.addr,
                scope: index,
            };
            match sender::discover(scoped.socket(found.port), timeout, &mut cancel_rx).await {
                Ok(info) => match &info.model_name {
                    Some(model) => println!(
                        "  discover: {:?} ({model}){}",
                        info.computer_name,
                        if info.has_record { " record" } else { "" }
                    ),
                    None => println!(
                        "  discover: {:?}{}",
                        info.computer_name,
                        if info.has_record { " record" } else { "" }
                    ),
                },
                Err(SendError::Cancelled) => {
                    signal.abort();
                    eprintln!("cancelled");
                    return Ok(ExitCode::from(EXIT_CANCELLED));
                }
                Err(e) => eprintln!("  discover failed: {e}"),
            }
        }
    }
    signal.abort();
    Ok(ExitCode::from(EXIT_OK))
}

/// Browses for receivers, printing each one as it resolves.
async fn browse_blocking(
    iface: &str,
    seconds: u64,
    cancel: &mut watch::Receiver<bool>,
    print: bool,
) -> Result<(Vec<awdl_mdns::Receiver>, awdl_mdns::Summary), String> {
    let iface = iface.to_string();
    let flag = Arc::new(AtomicBool::new(*cancel.borrow()));
    let watcher_flag = flag.clone();
    let mut watch_rx = cancel.clone();
    let watcher = tokio::spawn(async move {
        loop {
            match watch_rx.changed().await {
                Ok(()) if *watch_rx.borrow() => {
                    watcher_flag.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(()) => {}
                Err(_) => break,
            }
        }
    });
    let result = tokio::task::spawn_blocking(move || {
        let mut receivers: Vec<awdl_mdns::Receiver> = Vec::new();
        let summary = awdl_mdns::browse(&iface, AIRDROP_SERVICE, seconds, &flag, |event| {
            match event {
                awdl_mdns::Event::Receiver(found) => {
                    if print {
                        println!(
                            "receiver {}  host {}.local  [{}%{iface}]:{}  flags=0x{:x} ({})",
                            found.instance,
                            found.host,
                            found.addr,
                            found.port,
                            found.flags,
                            found.flags
                        );
                    }
                    match receivers
                        .iter_mut()
                        .find(|known| known.instance == found.instance)
                    {
                        Some(known) => *known = found,
                        None => receivers.push(found),
                    }
                }
                awdl_mdns::Event::Record { .. } => {}
                awdl_mdns::Event::Malformed { line } => eprintln!("{line}"),
            }
            true
        });
        (receivers, summary)
    })
    .await;
    watcher.abort();
    let (receivers, summary) = result.map_err(|e| format!("browse task: {e}"))?;
    let summary = summary.map_err(|e| format!("browse: {e}"))?;
    Ok((receivers, summary))
}

/// How `send` chooses its receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Selector {
    /// The current mDNS instance label (changes on every BLE wake).
    Peer(String),
    /// The exact `/Discover` `ReceiverComputerName` (case-sensitive).
    PeerName(String),
    /// Exactly one resolved receiver.
    Any,
    /// A caller-supplied address and port.
    Addr { addr: String, port: u16 },
}

#[derive(Debug, Clone)]
struct Choice {
    receiver: SocketAddrV6,
    flags: u32,
    info: Option<ReceiverInfo>,
}

/// Parses and validates exactly one selector.
fn parse_selector(
    peer: Option<String>,
    peer_name: Option<String>,
    any: bool,
    addr: Option<String>,
    port: Option<String>,
) -> Result<Selector, String> {
    let count = usize::from(peer.is_some())
        + usize::from(peer_name.is_some())
        + usize::from(any)
        + usize::from(addr.is_some());
    if count == 0 {
        return Err(
            "send needs --peer INSTANCE, --peer-name NAME, --any, or --addr ADDR --port N".into(),
        );
    }
    if count > 1 {
        return Err("give exactly one of --peer, --peer-name, --any or --addr".into());
    }
    if let Some(instance) = peer {
        if port.is_some() {
            return Err("--port applies to --addr; --peer uses the SRV port".into());
        }
        return Ok(Selector::Peer(instance));
    }
    if let Some(name) = peer_name {
        if port.is_some() {
            return Err("--port applies to --addr; --peer-name uses the SRV port".into());
        }
        return Ok(Selector::PeerName(name));
    }
    if any {
        if port.is_some() {
            return Err("--port applies to --addr; --any uses the SRV port".into());
        }
        return Ok(Selector::Any);
    }
    let addr = addr.expect("count is one");
    let port = port.ok_or("--addr needs --port (use --peer/--peer-name/--any for the SRV port)")?;
    Ok(Selector::Addr {
        addr,
        port: parse_port(Some(port), 0)?,
    })
}

fn choice_from_receiver(receiver: awdl_mdns::Receiver, scope: u32) -> Choice {
    Choice {
        receiver: ScopedAddr {
            ip: receiver.addr,
            scope,
        }
        .socket(receiver.port),
        flags: receiver.flags,
        info: None,
    }
}

/// `--any`: exactly one resolved receiver, or exit 3 with the list.
fn choose_one(
    receivers: &[awdl_mdns::Receiver],
    iface: &str,
    scope: u32,
) -> Result<Choice, SendError> {
    match receivers {
        [] => Err(SendError::Unreachable(format!(
            "no {AIRDROP_SERVICE} receiver resolved on {iface}"
        ))),
        [one] => Ok(choice_from_receiver(one.clone(), scope)),
        many => Err(SendError::Unreachable(format!(
            "--any: {} receivers resolved on {iface}; choose one with --peer or --peer-name:\n{}",
            many.len(),
            receiver_lines(many, iface)
        ))),
    }
}

/// `--peer-name`: exactly one receiver whose `/Discover` name matches, or
/// exit 3 with the list.
fn choose_one_name(
    matches: &[(awdl_mdns::Receiver, ReceiverInfo)],
    iface: &str,
    scope: u32,
    name: &str,
) -> Result<Choice, SendError> {
    match matches {
        [] => Err(SendError::Unreachable(format!(
            "no receiver on {iface} answered /Discover with the exact name {name:?}; names are unauthenticated"
        ))),
        [(receiver, info)] => Ok(Choice {
            receiver: ScopedAddr {
                ip: receiver.addr,
                scope,
            }
            .socket(receiver.port),
            flags: receiver.flags,
            info: Some(info.clone()),
        }),
        many => Err(SendError::Unreachable(format!(
            "more than one receiver on {iface} answered /Discover with {name:?}:\n{}",
            name_lines(many, iface)
        ))),
    }
}

fn receiver_lines(receivers: &[awdl_mdns::Receiver], iface: &str) -> String {
    receivers
        .iter()
        .map(|receiver| {
            format!(
                "  {}  host {}.local  [{}%{}]:{}  flags=0x{:x}",
                receiver.instance,
                receiver.host,
                receiver.addr,
                iface,
                receiver.port,
                receiver.flags
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn name_lines(matches: &[(awdl_mdns::Receiver, ReceiverInfo)], iface: &str) -> String {
    matches
        .iter()
        .map(|(receiver, info)| {
            format!(
                "  {}  host {}.local  [{}%{}]:{}  discover {:?} model {:?}",
                receiver.instance,
                receiver.host,
                receiver.addr,
                iface,
                receiver.port,
                info.computer_name,
                info.model_name
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `--peer-name` is exact and case-sensitive: names are unauthenticated, so
/// a fuzzy match would only add ambiguity.
fn exact_name(info: &ReceiverInfo, name: &str) -> bool {
    info.computer_name == name
}

async fn send(args: &[String]) -> Result<ExitCode, String> {
    let mut opts = Opts::parse(args)?;
    if opts.flag("help") {
        print!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let iface = opts.value("iface")?;
    let peer = opts.value("peer")?;
    let peer_name = opts.value("peer-name")?;
    let any = opts.flag("any");
    let addr_text = match (opts.value("addr")?, opts.value("to")?) {
        (Some(a), None) | (None, Some(a)) => Some(a),
        (Some(_), Some(_)) => return Err("give --addr or --to, not both".into()),
        (None, None) => None,
    };
    let port_text = opts.value("port")?;
    let selector = parse_selector(peer, peer_name, any, addr_text, port_text)?;
    let name = opts.value("name")?.unwrap_or_else(hostname);
    let gzip = opts.flag("gzip");
    let timeout = Duration::from_secs(parse_seconds(opts.value("timeout")?, DEFAULT_TIMEOUT)?);
    let ask_timeout = Duration::from_secs(parse_ask_timeout(opts.value("ask-timeout")?)?);
    let wait_for_peer = match opts.value("wait-for-peer")? {
        Some(seconds) => Some(parse_seconds(Some(seconds), 0)?),
        None => None,
    };
    let file_arg = opts.value("file")?;
    let mut files: Vec<PathBuf> = std::mem::take(&mut opts.rest)
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if let Some(file) = file_arg {
        if !files.is_empty() {
            return Err("give FILE or --file, not both".into());
        }
        files.push(PathBuf::from(file));
    }
    if files.is_empty() {
        return Err("send needs at least one FILE".into());
    }
    let opts = opts.ensure_known()?;
    drop(opts);

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let signal = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = cancel_tx.send(true);
    });

    let (iface_name, scope, explicit) = match &selector {
        Selector::Addr { addr, port } => {
            let scoped = addr::parse(addr, iface.as_deref())?;
            (None, scoped.scope, Some(scoped.socket(*port)))
        }
        _ => {
            let iface = match iface {
                Some(iface) => iface,
                None => {
                    signal.abort();
                    return Err("--peer, --peer-name and --any need --iface to browse on".into());
                }
            };
            let scope = addr::index(&iface)?;
            (Some(iface), scope, None)
        }
    };
    if wait_for_peer.is_some() && matches!(selector, Selector::Addr { .. }) {
        signal.abort();
        return Err("--wait-for-peer only applies to --peer, --peer-name or --any".into());
    }

    // The first choice gives the TXT flags for the archive. It is not the
    // address trusted for /Discover: that is re-resolved below.
    let window = wait_for_peer.unwrap_or(timeout.as_secs());
    let first = match &selector {
        Selector::Addr { .. } => Choice {
            receiver: explicit.expect("explicit address"),
            flags: 0,
            info: None,
        },
        Selector::Peer(instance) => {
            let iface = iface_name.as_deref().expect("network selector");
            let found = match resolve_peer(iface, instance, window, &mut cancel_rx).await {
                Ok(found) => found,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            };
            println!(
                "resolved {instance} to {}.local [{}%{}]:{} flags=0x{:x}",
                found.host, found.addr, iface, found.port, found.flags
            );
            choice_from_receiver(found, scope)
        }
        Selector::Any => {
            let iface = iface_name.as_deref().expect("network selector");
            let all = match resolve_all(iface, window, &mut cancel_rx).await {
                Ok(all) => all,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            };
            match choose_one(&all, iface, scope) {
                Ok(choice) => choice,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            }
        }
        Selector::PeerName(name) => {
            let iface = iface_name.as_deref().expect("network selector");
            let matches = match resolve_by_name(iface, name, window, timeout, &mut cancel_rx).await
            {
                Ok(matches) => matches,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            };
            match choose_one_name(&matches, iface, scope, name) {
                Ok(choice) => choice,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            }
        }
    };

    let mut options = sender::Options {
        receiver: first.receiver,
        receiver_flags: first.flags,
        name,
        files,
        gzip,
        timeout,
        ask_timeout,
    };
    // Hash and build the archive once the flags are known. The target is
    // re-resolved again after this, immediately before /Discover.
    let prepared = match sender::prepare(&options).await {
        Ok(prepared) => prepared,
        Err(e) => {
            signal.abort();
            return Ok(exit_for_error(e));
        }
    };

    // Re-resolve immediately before /Discover. For --peer-name the refresh
    // includes the /Discover match, so send_prepared uses that answer and
    // goes straight to /Ask.
    let refresh = REFRESH_SECONDS.min(timeout.as_secs()).max(1);
    let final_choice = match &selector {
        Selector::Addr { .. } => Choice {
            receiver: explicit.expect("explicit address"),
            flags: 0,
            info: None,
        },
        Selector::Peer(instance) => {
            let iface = iface_name.as_deref().expect("network selector");
            match resolve_peer(iface, instance, refresh, &mut cancel_rx).await {
                Ok(found) => choice_from_receiver(found, scope),
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            }
        }
        Selector::Any => {
            let iface = iface_name.as_deref().expect("network selector");
            let all = match resolve_all(iface, refresh, &mut cancel_rx).await {
                Ok(all) => all,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            };
            match choose_one(&all, iface, scope) {
                Ok(choice) => choice,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            }
        }
        Selector::PeerName(name) => {
            let iface = iface_name.as_deref().expect("network selector");
            let matches = match resolve_by_name(iface, name, refresh, timeout, &mut cancel_rx).await
            {
                Ok(matches) => matches,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            };
            match choose_one_name(&matches, iface, scope, name) {
                Ok(choice) => choice,
                Err(e) => {
                    signal.abort();
                    return Ok(exit_for_error(e));
                }
            }
        }
    };
    options.receiver = final_choice.receiver;
    options.receiver_flags = final_choice.flags;

    let (events, mut updates) = tokio::sync::mpsc::unbounded_channel();
    let printer = tokio::spawn(async move {
        let mut last = 0u64;
        while let Some(event) = updates.recv().await {
            match event {
                owly_airdrop::driver::sender::Event::Accepted => {
                    eprintln!("accepted; uploading")
                }
                owly_airdrop::driver::sender::Event::Progress(progress) => {
                    if progress.sent == progress.total || progress.sent - last >= 256 << 10 {
                        last = progress.sent;
                        let percent = if progress.total == 0 {
                            0.0
                        } else {
                            100.0 * progress.sent as f64 / progress.total as f64
                        };
                        eprint!(
                            "\r{} / {} bytes ({percent:.1}%)",
                            progress.sent, progress.total
                        );
                    }
                }
            }
        }
        eprintln!();
    });

    let result = sender::send_prepared(
        &options,
        prepared,
        final_choice.info,
        Some(events),
        cancel_rx,
    )
    .await;
    let _ = printer.await;
    signal.abort();
    match result {
        Ok(Sent::Delivered) => Ok(ExitCode::from(EXIT_OK)),
        Ok(Sent::Declined) => {
            eprintln!("declined: the receiver did not accept the transfer");
            Ok(ExitCode::from(EXIT_DECLINED))
        }
        Err(e) => Ok(exit_for_error(e)),
    }
}

/// One browse round, never longer than the remaining deadline.
fn round_seconds(deadline: tokio::time::Instant) -> u64 {
    deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs()
        .clamp(1, ROUND_SECONDS)
}

fn merge_receiver(all: &mut Vec<awdl_mdns::Receiver>, receiver: awdl_mdns::Receiver) {
    if let Some(index) = all
        .iter()
        .position(|known| known.instance == receiver.instance)
    {
        all[index] = receiver;
    } else if all.len() < awdl_mdns::MAX_INSTANCES {
        all.push(receiver);
    }
}

/// Browses in short rounds until `instance` resolves, for at most `seconds`.
async fn resolve_peer(
    iface: &str,
    instance: &str,
    seconds: u64,
    cancel: &mut watch::Receiver<bool>,
) -> Result<awdl_mdns::Receiver, SendError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while tokio::time::Instant::now() < deadline {
        if *cancel.borrow() {
            return Err(SendError::Cancelled);
        }
        let round = round_seconds(deadline);
        let (found, summary) = browse_blocking(iface, round, cancel, false)
            .await
            .map_err(SendError::Unreachable)?;
        if summary.cancelled {
            return Err(SendError::Cancelled);
        }
        if let Some(found) = found
            .into_iter()
            .find(|receiver| receiver.instance.eq_ignore_ascii_case(instance))
        {
            return Ok(found);
        }
    }
    Err(SendError::Unreachable(format!(
        "receiver {instance:?} not found on {iface} in {seconds}s"
    )))
}

/// Collects every receiver that resolves in `seconds`. Once at least one is
/// found, stops after [`QUIET_ROUNDS`] rounds with no new instance.
async fn resolve_all(
    iface: &str,
    seconds: u64,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Vec<awdl_mdns::Receiver>, SendError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut all: Vec<awdl_mdns::Receiver> = Vec::new();
    let mut quiet = 0u8;
    while tokio::time::Instant::now() < deadline {
        if *cancel.borrow() {
            return Err(SendError::Cancelled);
        }
        let round = round_seconds(deadline);
        let (found, summary) = browse_blocking(iface, round, cancel, false)
            .await
            .map_err(SendError::Unreachable)?;
        if summary.cancelled {
            return Err(SendError::Cancelled);
        }
        let before = all.len();
        for receiver in found {
            merge_receiver(&mut all, receiver);
        }
        if !all.is_empty() {
            if all.len() == before {
                quiet += 1;
                if quiet >= QUIET_ROUNDS {
                    break;
                }
            } else {
                quiet = 0;
            }
        }
    }
    Ok(all)
}

/// Resolves every receiver seen during `seconds` and asks each one
/// `/Discover` immediately after the browse round that found it, returning
/// the ones whose `ReceiverComputerName` equals `name` exactly. The window
/// is not cut short while no match has been found, so `--wait-for-peer` can
/// wait for a Mac that wakes late.
async fn resolve_by_name(
    iface: &str,
    name: &str,
    seconds: u64,
    discover_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Vec<(awdl_mdns::Receiver, ReceiverInfo)>, SendError> {
    let scope = addr::index(iface).map_err(SendError::Unreachable)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut seen: Vec<(String, SocketAddrV6)> = Vec::new();
    let mut matches = Vec::new();
    while tokio::time::Instant::now() < deadline {
        if *cancel.borrow() {
            return Err(SendError::Cancelled);
        }
        let round = round_seconds(deadline);
        let (found, summary) = browse_blocking(iface, round, cancel, false)
            .await
            .map_err(SendError::Unreachable)?;
        if summary.cancelled {
            return Err(SendError::Cancelled);
        }
        for receiver in found {
            let socket = ScopedAddr {
                ip: receiver.addr,
                scope,
            }
            .socket(receiver.port);
            if seen
                .iter()
                .any(|(instance, known)| instance == &receiver.instance && *known == socket)
            {
                continue;
            }
            if seen.len() >= awdl_mdns::MAX_INSTANCES {
                continue;
            }
            seen.push((receiver.instance.clone(), socket));
            match sender::discover(socket, discover_timeout, cancel).await {
                Ok(info) if exact_name(&info, name) => {
                    if !matches
                        .iter()
                        .any(|(known, _): &(awdl_mdns::Receiver, ReceiverInfo)| {
                            known.instance == receiver.instance
                        })
                    {
                        matches.push((receiver, info));
                    }
                }
                Ok(_) => {}
                Err(SendError::Cancelled) => return Err(SendError::Cancelled),
                Err(e) => eprintln!("  discover {} failed: {e}", receiver.instance),
            }
        }
        if !matches.is_empty() {
            break;
        }
    }
    Ok(matches)
}

fn exit_for_error(error: SendError) -> ExitCode {
    let code = match &error {
        SendError::Unreachable(_) => EXIT_NOT_FOUND,
        SendError::Protocol(_) => EXIT_PROTOCOL,
        SendError::Timeout(_) => EXIT_TIMEOUT,
        SendError::Cancelled => EXIT_CANCELLED,
    };
    match &error {
        SendError::Cancelled => eprintln!("cancelled"),
        SendError::Unreachable(message) => eprintln!("not found or unreachable: {message}"),
        SendError::Protocol(message) => eprintln!("protocol error: {message}"),
        SendError::Timeout(message) => eprintln!("timeout: {message}"),
    }
    ExitCode::from(code)
}

fn show_request(request: &Request) {
    let ask = &request.ask;
    eprintln!(
        "\nunverified display name {:?} (model {:?}) wants to send (request {}, {}):",
        ask.sender_computer_name, ask.sender_model_name, request.id, request.peer
    );
    match &ask.offer {
        Offer::Files(files) => {
            for file in files {
                let kind = if file.is_directory {
                    "directory"
                } else {
                    file.file_type.as_str()
                };
                match file.size {
                    Some(size) => eprintln!("  {:?}  {kind}  {size} bytes", file.name),
                    None => eprintln!("  {:?}  {kind}  size unknown", file.name),
                }
            }
        }
        Offer::Urls(urls) => {
            for url in urls {
                eprintln!("  link {url:?}");
            }
        }
    }
    match &ask.sender_record {
        Some(_) => {
            eprintln!("  sender record: present; not verified; Everyone mode accepts any sender")
        }
        None => {
            eprintln!("  sender record: absent; not verified; Everyone mode accepts any sender")
        }
    }
    if let Some(total) = request.offered {
        eprintln!("  total: {total} bytes");
    }
    eprintln!(
        "  /Ask sha256 (authorizes exactly this file list and sizes): {}",
        consent::request_sha256(&request.ask)
    );
}

async fn prompt(
    stdin: &mut tokio::io::Lines<tokio::io::BufReader<tokio::io::Stdin>>,
    ask_timeout: Duration,
) -> bool {
    if !std::io::stdin().is_terminal() {
        eprintln!("no terminal to ask on; declined (use --lab-auto-accept HASH for lab tests)");
        return false;
    }
    eprint!("accept? [y/N] ");
    match tokio::time::timeout(ask_timeout, stdin.next_line()).await {
        Ok(Ok(Some(line))) => matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"),
        Ok(_) => false,
        Err(_) => {
            eprintln!("timed out");
            false
        }
    }
}

fn parse_port(text: Option<String>, default: u16) -> Result<u16, String> {
    match text {
        None => Ok(default),
        Some(text) => text.parse().map_err(|e| format!("--port {text}: {e}")),
    }
}

fn parse_seconds(text: Option<String>, default: u64) -> Result<u64, String> {
    match text {
        None => Ok(default),
        Some(text) => {
            let seconds: u64 = text
                .parse()
                .map_err(|e| format!("--seconds/--timeout {text}: {e}"))?;
            if seconds == 0 {
                return Err("a duration must be at least one second".into());
            }
            Ok(seconds)
        }
    }
}

/// The `/Ask` wait is a human, so it has a longer default and a cap.
fn parse_ask_timeout(text: Option<String>) -> Result<u64, String> {
    let seconds = parse_seconds(text, DEFAULT_ASK_TIMEOUT)?;
    if seconds > MAX_ASK_TIMEOUT {
        return Err(format!(
            "--ask-timeout {seconds}: at most {MAX_ASK_TIMEOUT} seconds"
        ));
    }
    Ok(seconds)
}

/// Parses `123`, `16K`, `4M`, `2G` (powers of 1024).
fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let (digits, factor) = match text.chars().last() {
        Some('k' | 'K') => (&text[..text.len() - 1], 1 << 10),
        Some('m' | 'M') => (&text[..text.len() - 1], 1 << 20),
        Some('g' | 'G') => (&text[..text.len() - 1], 1 << 30),
        _ => (text, 1),
    };
    let value: u64 = digits
        .parse()
        .map_err(|e| format!("--max-bytes {text}: {e}"))?;
    value
        .checked_mul(factor)
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("--max-bytes {text}: out of range"))
}

fn default_state_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(dir).join("awdl-airdrop"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("awdl-airdrop"));
    }
    Ok(PathBuf::from(".awdl-airdrop"))
}

#[cfg(unix)]
fn hostname() -> String {
    use std::ffi::CStr;

    let mut buf = [0u8; 256];
    // SAFETY: buf is a writable array of len bytes for gethostname to fill.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return "awdl-airdrop".into();
    }
    // SAFETY: gethostname NUL-terminates the name or truncates it; the
    // buffer is valid and zero-initialised.
    CStr::from_bytes_until_nul(&buf)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "awdl-airdrop".into())
}

#[cfg(not(unix))]
fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "awdl-airdrop".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_accept_suffixes() {
        assert_eq!(parse_size("123").unwrap(), 123);
        assert_eq!(parse_size("4K").unwrap(), 4096);
        assert_eq!(parse_size("2M").unwrap(), 2 << 20);
        assert_eq!(parse_size("4g").unwrap(), 4 << 30);
        assert!(parse_size("0").is_err());
        assert!(parse_size("nope").is_err());
        assert!(parse_size("18446744073709551615G").is_err());
    }

    #[test]
    fn options_reject_unknown_keys() {
        let opts = Opts::parse(&["--addr".into(), "::1".into(), "--bogus=x".into()]).unwrap();
        assert!(opts.ensure_known().is_err());
    }

    #[test]
    fn options_parse_positional_and_equals() {
        let opts = Opts::parse(&["--port=8770".into(), "file.txt".into()]).unwrap();
        assert_eq!(opts.values.get("port").unwrap(), "8770");
        assert_eq!(opts.rest, ["file.txt"]);
    }

    #[test]
    fn option_values_must_not_look_like_options_or_be_empty() {
        // The bug: an empty $PEER made --wait-for-peer the value of --peer.
        assert!(Opts::parse(&["--peer".into(), "--wait-for-peer".into(), "60".into()]).is_err());
        assert!(Opts::parse(&["--peer".into(), "".into()]).is_err());
        assert!(Opts::parse(&["--peer=".into()]).is_err());
        assert!(Opts::parse(&["--addr".into(), "--port".into(), "8770".into()]).is_err());
        assert!(Opts::parse(&["--peer-name".into(), "".into()]).is_err());
        let opts = Opts::parse(&["--peer".into(), "abc".into()]).unwrap();
        assert_eq!(opts.values.get("peer").unwrap(), "abc");
    }

    #[test]
    fn selectors_are_exclusive_and_addr_needs_a_port() {
        assert!(parse_selector(Some("a".into()), None, false, None, None).is_ok());
        assert!(parse_selector(None, Some("Mac".into()), false, None, None).is_ok());
        assert!(parse_selector(None, None, true, None, None).is_ok());
        assert!(
            parse_selector(
                None,
                None,
                false,
                Some("fe80::1".into()),
                Some("8770".into())
            )
            .is_ok()
        );
        assert!(parse_selector(None, None, false, Some("fe80::1".into()), None).is_err());
        assert!(parse_selector(Some("a".into()), Some("Mac".into()), false, None, None).is_err());
        assert!(parse_selector(Some("a".into()), None, true, None, None).is_err());
        assert!(parse_selector(Some("a".into()), None, false, None, Some("8770".into())).is_err());
    }

    fn receiver(instance: &str, addr: &str, port: u16, flags: u32) -> awdl_mdns::Receiver {
        awdl_mdns::Receiver {
            instance: instance.to_string(),
            host: format!("awdl-{instance}"),
            port,
            addr: addr.parse().unwrap(),
            flags,
        }
    }

    fn info(name: &str) -> ReceiverInfo {
        ReceiverInfo {
            computer_name: name.to_string(),
            model_name: None,
            has_record: false,
        }
    }

    #[test]
    fn any_requires_exactly_one_receiver() {
        let none: [awdl_mdns::Receiver; 0] = [];
        match choose_one(&none, "awdl0", 7) {
            Err(SendError::Unreachable(message)) => {
                assert!(message.contains("no _airdrop._tcp receiver"), "{message}")
            }
            other => panic!("expected no receiver, got {other:?}"),
        }

        let one = [receiver("aaaaaaaaaaaa", "fe80::1", 61234, 0x89)];
        let choice = choose_one(&one, "awdl0", 7).unwrap();
        assert_eq!(choice.receiver.port(), 61234);
        assert_eq!(choice.receiver.scope_id(), 7);
        assert_eq!(choice.flags, 0x89);

        let two = [
            receiver("aaaaaaaaaaaa", "fe80::1", 61234, 0x89),
            receiver("bbbbbbbbbbbb", "fe80::2", 8770, 0x89),
        ];
        match choose_one(&two, "awdl0", 7) {
            Err(SendError::Unreachable(message)) => {
                assert!(message.contains("2 receivers resolved"), "{message}");
                assert!(message.contains("aaaaaaaaaaaa"), "{message}");
                assert!(message.contains("bbbbbbbbbbbb"), "{message}");
            }
            other => panic!("expected an ambiguous list, got {other:?}"),
        }
    }

    #[test]
    fn peer_name_is_exact_and_case_sensitive() {
        let first = receiver("aaaaaaaaaaaa", "fe80::1", 61234, 0x89);
        let second = receiver("bbbbbbbbbbbb", "fe80::2", 8770, 0x89);

        let matches = [(first.clone(), info("MacBook Pro"))];
        let choice = choose_one_name(&matches, "awdl0", 7, "MacBook Pro").unwrap();
        assert_eq!(
            choice.info.as_ref().map(|i| i.computer_name.as_str()),
            Some("MacBook Pro")
        );

        let lower = info("macbook pro");
        assert!(!exact_name(&lower, "MacBook Pro"));
        assert!(exact_name(&info("MacBook Pro"), "MacBook Pro"));
        assert!(!exact_name(&info("MacBook Pro "), "MacBook Pro"));

        let both = [(first, info("MacBook Pro")), (second, info("MacBook Pro"))];
        match choose_one_name(&both, "awdl0", 7, "MacBook Pro") {
            Err(SendError::Unreachable(message)) => {
                assert!(message.contains("more than one"), "{message}");
                assert!(message.contains("aaaaaaaaaaaa"), "{message}");
                assert!(message.contains("bbbbbbbbbbbb"), "{message}");
            }
            other => panic!("expected an ambiguous name list, got {other:?}"),
        }
    }

    #[test]
    fn sender_id_is_not_reused() {
        assert_ne!(sender::service_id().unwrap(), sender::service_id().unwrap());
    }

    #[test]
    fn lab_auto_accept_is_only_a_request_hash() {
        assert!(Consent::lab_auto_accept("MacBook Pro").is_err());
        assert!(Consent::lab_auto_accept("photo.jpg").is_err());
        assert!(Consent::lab_auto_accept(&"ab".repeat(32)).is_ok());
    }

    #[test]
    fn the_old_name_matching_switch_is_gone() {
        let opts = Opts::parse(&["--accept-once-for".into(), "Mac".into()]).expect("parse");
        assert!(opts.ensure_known().is_err());
    }

    #[test]
    fn exit_codes_are_distinct() {
        assert_eq!(
            exit_for_error(SendError::Unreachable(String::new())),
            ExitCode::from(3)
        );
        assert_eq!(
            exit_for_error(SendError::Protocol(String::new())),
            ExitCode::from(4)
        );
        assert_eq!(
            exit_for_error(SendError::Timeout(String::new())),
            ExitCode::from(6)
        );
        assert_eq!(exit_for_error(SendError::Cancelled), ExitCode::from(5));
    }

    #[test]
    fn seconds_must_be_positive() {
        assert_eq!(parse_seconds(None, 30).unwrap(), 30);
        assert_eq!(parse_seconds(Some("5".into()), 0).unwrap(), 5);
        assert!(parse_seconds(Some("0".into()), 0).is_err());
        assert!(parse_seconds(Some("x".into()), 0).is_err());
    }

    #[test]
    fn ask_timeout_defaults_to_two_minutes_and_is_capped() {
        assert_eq!(parse_ask_timeout(None).unwrap(), 120);
        assert_eq!(parse_ask_timeout(Some("300".into())).unwrap(), 300);
        assert!(parse_ask_timeout(Some("0".into())).is_err());
        assert!(parse_ask_timeout(Some("601".into())).is_err());
    }
}
