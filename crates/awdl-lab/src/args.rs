//! Command-line parsing. Every state-changing command needs its interface
//! (and, where a channel is used, its frequency) spelled out.

use std::time::Duration;

/// Usage text.
pub const USAGE: &str = "\
awdl-lab: opt-in, reversible nl80211 experiments (Linux/Android, root)

  awdl-lab status
  awdl-lab sta-up    --ifname NAME [--phy N]
  awdl-lab ibss-up   --ifname NAME --freq MHZ [--phy N] [--ssid S] [--wifi-off]
  awdl-lab listen    --ifname NAME [--freq MHZ] [--seconds N] [--all-actions]
  awdl-lab send-psf  --ifname NAME --freq MHZ [--seconds N] [--name HOST] [--all-actions]
                     [--metric N]  (override the advertised election metric)
  awdl-lab teardown  --ifname NAME [--sta wlan0] [--wait N] [--wifi-on]
  awdl-lab set-channel --ifname NAME --freq MHZ       (monitor interface)
  awdl-lab set-country --alpha2 CC
  awdl-lab netif-cleanup [--netif-name NAME] [--state-dir DIR] [--sweep-signature]
                     (recover only what a killed --netif session journaled and
                      still matches exactly; refuses while NAME exists;
                      --sweep-signature is an explicit emergency fallback)
  awdl-lab mon-session --ifname NAME --freq MHZ [--seconds N] [--tx [--name HOST] [--data]]
                     [--netif [--netif-name NAME]] [--state-dir DIR]
                     [--no-pacing | --pace-budget FRAMES | --pace-airtime US]
                     [--no-backpressure] [--pace-legacy] [--pace-aimd]
                     [--presence fixed|share] [--keepalive-ms MS]
                     [--trace-icmp FILE]
                     (monitor interface: AF_PACKET RX into an owly-awdl node;
                      --tx sends its action frames, needs kernel patch 0002;
                      --netif creates awdl0 and carries the node's IPv6 packets,
                      holding the one-session lock and ownership journal in DIR)
  awdl-lab mdns-advertise [--ifname awdl0] [--service _openawdl-test._tcp]
                     [--instance NAME] [--host NAME] [--port N] [--txt K=V]...
                     [--seconds N]      (DNS-SD advertiser on an existing awdl0)
                     --airdrop         publish Owly's _airdrop._tcp records instead:
                                       port 8770, flags from --flags (default 0x89)
  awdl-lab mdns-browse [--ifname awdl0] [--service _openawdl-test._tcp]
                     [--seconds N]      (DNS-SD browser on an existing awdl0)
  awdl-lab serve --stdio --root DIR [--ifname awdl0]
                     (privileged Android app backend; fixed line-JSON
                      protocol on stdin/stdout, no listening socket)
  awdl-lab pcap      --file PATH [--examples N]       (any host; no device)
  awdl-lab tcp-bench recv --bind-if IF --port P [--out FILE] [--timeout S]
  awdl-lab tcp-bench send --bind-if IF --to ADDR%IF --port P (--size N | --file F)
                     [--seed N] [--timeout S]
                     (one TCP transfer over the interface, one JSON line;
                      reproducible payloads from --seed, default 1)

sta-up creates an extra, unassociated STATION interface. listen registers
for AWDL action frames and, with --freq, keeps the radio on that channel with
remain-on-channel. send-psf does the same and also runs an owly-awdl node,
transmitting its PSFs/MIFs and feeding it what is received; sending AWDL
frames from a STATION needs a kernel with CONFIG_CFG80211_AWDL_MGMT_TX.

ibss-up creates an ADHOC interface and joins an IBSS with the AWDL BSSID
00:25:00:ff:94:73. On the Poco F3 it panics the kernel: do not use it there. teardown leaves it and deletes the interface; it refuses
the station interface and anything neither ADHOC nor named awdl*. Run
teardown after every session.

qcacld refuses an IBSS while the station is connected. --wifi-off turns
Android Wi-Fi off first (cmd wifi set-wifi-enabled disabled); teardown
--wifi-on turns it back on. A failed ibss-up --wifi-off turns it back on.

mon-session --tx --data sends the node's data frames; with --netif they come
from the awdl0 TAP. Bulk data is paced by default: --pace-budget N is the
number of data frames per 16 TU availability window (default 8, about 488
frames/s), --pace-airtime US charges an estimated airtime budget instead
(frame length at the frame's PHY rate plus a fixed overhead, an estimate),
and --no-pacing restores the uncapped baseline for A/B experiments. Reads of
the TAP pause above the pacer's high watermark and resume below the low one
so TCP sees backpressure; --no-backpressure disables that for A/B, and
--pace-legacy restores the old queue-order pacer with neither backpressure
nor the window-tail check. --pace-aimd adapts the budget from the lagging,
aggregate sysfs tx_errors delta (default off). Action and sync frames are
never paced.
";

/// A parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// List interfaces and their BSS state (read-only).
    Status,
    /// Create the ADHOC interface and join the AWDL-BSSID IBSS.
    IbssUp {
        ifname: String,
        freq: u32,
        phy: Option<u32>,
        ssid: String,
        /// Turn Android Wi-Fi off first, so the station is not connected.
        wifi_off: bool,
    },
    /// An owly-awdl node on a monitor interface (AF_PACKET + radiotap).
    MonSession {
        ifname: String,
        freq: u32,
        duration: Duration,
        /// Transmit the node's action frames, with this host name.
        tx_name: Option<String>,
        /// Also transmit its data frames.
        data: bool,
        /// Create a TAP link for the node's IPv6 packets.
        netif: bool,
        /// The TAP link's name.
        netif_name: String,
        /// The private state directory for the session lock and journal.
        state_dir: Option<String>,
        /// Experiment: a timer's actions go out after the next wait.
        defer_timer_tx: bool,
        /// Data frames per 16 TU window; `None` disables pacing.
        pace_budget: Option<u32>,
        /// Write the opt-in ICMPv6 stage trace to this file.
        trace_icmp: Option<String>,
        /// Send a small unicast echo to the first valid peer every N ms.
        keepalive_ms: Option<u32>,
        /// Estimated airtime per 16 TU window instead of a frame budget.
        pace_airtime_us: Option<u32>,
        /// Stop reading the TAP above the pacer's high watermark.
        pace_backpressure: bool,
        /// Round-robin across peers rather than queue-order service.
        pace_fair: bool,
        /// The old open-loop pacer control.
        pace_legacy: bool,
        /// Adapt the budget from the sysfs `tx_errors` delta.
        pace_aimd: bool,
        /// Experiment: advertise only the sync master's slots.
        presence_share: bool,
    },
    /// Advertise one DNS-SD service over an existing `awdl0`.
    MdnsAdvertise {
        ifname: String,
        service: String,
        instance: Option<String>,
        host: Option<String>,
        port: u16,
        txt: Vec<String>,
        /// Publish `_airdrop._tcp` with Owly's record definitions.
        airdrop: bool,
        /// The AirDrop TXT `flags` value.
        flags: u32,
        duration: Duration,
    },
    /// Browse one DNS-SD service over an existing `awdl0`.
    MdnsBrowse {
        ifname: String,
        service: String,
        duration: Duration,
    },
    /// Set a monitor interface's channel (nl80211 SET_WIPHY).
    SetChannel { ifname: String, freq: u32 },
    /// Recover what a killed `--netif` session journaled.
    NetifCleanup {
        netif_name: String,
        state_dir: Option<String>,
        /// Emergency signature sweep, off by default.
        sweep_signature: bool,
    },
    /// Tell the driver which country it is in (nl80211 REQ_SET_REG, a
    /// cellular-base user hint, as qcacld accepts).
    SetCountry { alpha2: String },
    /// Privileged backend for the Android app: line-delimited JSON on
    /// stdin/stdout. No sockets of its own.
    Serve {
        /// The app's own files directory; every file the protocol names is
        /// confined to it.
        root: String,
        /// The TAP interface the session creates.
        ifname: String,
    },
    /// Summarise the AWDL frames in a monitor capture.
    Pcap { file: String, examples: usize },
    /// One TCP transfer over an interface (host or Android).
    TcpBench(TcpBench),
    /// Create an unassociated STATION interface and bring it up.
    StaUp { ifname: String, phy: Option<u32> },
    /// Register for AWDL action frames and print what arrives.
    Listen {
        ifname: String,
        freq: Option<u32>,
        duration: Duration,
        all_actions: bool,
    },
    /// Run an owly-awdl node: send its PSFs and MIFs, report TX status.
    SendPsf {
        ifname: String,
        freq: u32,
        duration: Duration,
        name: String,
        all_actions: bool,
        /// Advertise this election metric instead of owly-awdl's 60.
        metric: Option<u32>,
    },
    /// Leave the IBSS, delete the interface, check the station reconnects.
    Teardown {
        ifname: String,
        sta: String,
        wait: Duration,
        /// Turn Android Wi-Fi back on after deleting the interface.
        wifi_on: bool,
    },
}

/// A `tcp-bench` run: exactly one role and one payload source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpBench {
    /// Accept one connection and verify the payload.
    Recv(TcpBenchRecv),
    /// Connect once and send a seeded or file payload.
    Send(TcpBenchSend),
}

/// `tcp-bench recv` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpBenchRecv {
    /// Interface the listening socket is bound to.
    pub bind_if: String,
    pub port: u16,
    /// Optional file for the received payload.
    pub out: Option<String>,
    pub timeout: Duration,
}

/// `tcp-bench send` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpBenchSend {
    /// Interface the socket is bound to.
    pub bind_if: String,
    /// `ADDR%IF` the peer is reached at (link-local IPv6).
    pub to: String,
    pub port: u16,
    /// Seeded payload size (exactly one of this and `file`).
    pub size: Option<u64>,
    /// File whose bytes are sent (exactly one of this and `size`).
    pub file: Option<String>,
    /// Seed of the reproducible payload (default 1).
    pub seed: u64,
    pub timeout: Duration,
}

/// The default `--seed`: both ends of a benchmark must agree, so it is fixed
/// rather than random.
pub const TCP_BENCH_SEED: u64 = 1;

/// Parses `args` (without the program name).
pub fn parse(args: &[String]) -> Result<Command, String> {
    let (cmd, rest) = args.split_first().ok_or("no command")?;
    // tcp-bench has a role word before its options.
    if cmd == "tcp-bench" {
        return parse_tcp_bench(rest);
    }
    let mut opts = Opts::new(rest)?;
    let cmd = match cmd.as_str() {
        "status" => Command::Status,
        "ibss-up" => Command::IbssUp {
            ifname: opts.ifname()?,
            freq: opts.freq()?,
            phy: opts.take("--phy").map(|v| num(&v, "--phy")).transpose()?,
            ssid: opts.take("--ssid").unwrap_or_else(|| "awdl-lab".into()),
            wifi_off: opts.flag("--wifi-off"),
        },
        "mon-session" => {
            let tx_name = if opts.flag("--tx") {
                Some(opts.take("--name").unwrap_or_else(|| "awdl-lab".into()))
            } else {
                None
            };
            let data = opts.flag("--data");
            let netif = opts.flag("--netif");
            let netif_name = opts.take("--netif-name").unwrap_or_else(|| "awdl0".into());
            if netif && (tx_name.is_none() || !data) {
                return Err("--netif requires --tx and --data".into());
            }
            let no_pacing = opts.flag("--no-pacing");
            let budget = opts
                .take("--pace-budget")
                .map(|v| num(&v, "--pace-budget"))
                .transpose()?;
            let airtime = opts
                .take("--pace-airtime")
                .map(|v| num(&v, "--pace-airtime"))
                .transpose()?;
            let no_backpressure = opts.flag("--no-backpressure");
            let legacy = opts.flag("--pace-legacy");
            let aimd = opts.flag("--pace-aimd");
            if no_pacing
                && (budget.is_some() || airtime.is_some() || no_backpressure || legacy || aimd)
            {
                return Err("--no-pacing conflicts with --pace-budget, --pace-airtime, \
                     --no-backpressure, --pace-legacy and --pace-aimd"
                    .into());
            }
            if budget.is_some() && airtime.is_some() {
                return Err("--pace-budget and --pace-airtime are mutually exclusive".into());
            }
            if legacy && airtime.is_some() {
                return Err("--pace-legacy is frame-based; --pace-airtime conflicts".into());
            }
            if let Some(b) = budget
                && !(1..=1024).contains(&b)
            {
                return Err(format!("--pace-budget {b} is not 1..1024"));
            }
            if let Some(a) = airtime
                && !(1..=crate::pacer::PACE_WINDOW_US).contains(&u64::from(a))
            {
                return Err(format!(
                    "--pace-airtime {a} is not 1..{}",
                    crate::pacer::PACE_WINDOW_US
                ));
            }
            let pace_budget = if no_pacing || airtime.is_some() {
                None
            } else {
                Some(budget.unwrap_or(crate::pacer::DEFAULT_DATA_BUDGET))
            };
            let keepalive_ms = opts
                .take("--keepalive-ms")
                .map(|v| num(&v, "--keepalive-ms"))
                .transpose()?;
            if let Some(ms) = keepalive_ms {
                if !(10..=1000).contains(&ms) {
                    return Err(format!("--keepalive-ms {ms} is not 10..1000"));
                }
                if tx_name.is_none() || !data {
                    return Err("--keepalive-ms requires --tx and --data".into());
                }
            }
            let trace_icmp = opts.take("--trace-icmp");
            if let Some(path) = &trace_icmp
                && path.is_empty()
            {
                return Err("--trace-icmp needs a file name".into());
            }
            let presence_share = match opts.take("--presence").as_deref() {
                None | Some("fixed") => false,
                Some("share") => true,
                Some(other) => {
                    return Err(format!("--presence {other} is not fixed or share"));
                }
            };
            let pace_fair = !legacy;
            let pace_backpressure = !no_backpressure && !legacy;
            Command::MonSession {
                ifname: opts.ifname()?,
                freq: opts.freq()?,
                duration: opts.seconds("--seconds", 30)?,
                tx_name,
                data,
                defer_timer_tx: opts.flag("--defer-timer-tx"),
                netif,
                netif_name,
                state_dir: opts.take("--state-dir"),
                pace_budget,
                trace_icmp,
                keepalive_ms,
                pace_airtime_us: airtime,
                pace_backpressure,
                pace_fair,
                pace_legacy: legacy,
                pace_aimd: aimd,
                presence_share,
            }
        }
        "set-country" => {
            let a = opts.take("--alpha2").ok_or("--alpha2 is required")?;
            if a.len() != 2 || !a.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(format!("--alpha2 {a}: expected two capital letters"));
            }
            Command::SetCountry { alpha2: a }
        }
        "mdns-advertise" => {
            let airdrop = opts.flag("--airdrop");
            let port = match opts.take("--port") {
                Some(v) => num(&v, "--port")?,
                None => {
                    if airdrop {
                        crate::mdns::AIRDROP_PORT as u32
                    } else {
                        12345
                    }
                }
            };
            if port > u16::MAX as u32 {
                return Err(format!("--port {port} is not a TCP/UDP port"));
            }
            let flags = match opts.take("--flags") {
                Some(v) if airdrop => num_or_hex(&v, "--flags")?,
                Some(_) => return Err("--flags only applies to --airdrop".into()),
                None => crate::mdns::DEFAULT_AIRDROP_FLAGS,
            };
            let service = opts.take("--service");
            if airdrop && service.is_some() {
                return Err("--airdrop publishes _airdrop._tcp; drop --service".into());
            }
            let txt = opts.take_all("--txt");
            if airdrop && !txt.is_empty() {
                return Err("--airdrop publishes only the flags TXT record; drop --txt".into());
            }
            Command::MdnsAdvertise {
                ifname: opts.ifname_or("awdl0")?,
                service: service.unwrap_or_else(|| crate::mdns::DEFAULT_SERVICE.into()),
                instance: opts.take("--instance"),
                host: opts.take("--host"),
                port: port as u16,
                txt,
                airdrop,
                flags,
                duration: opts.seconds("--seconds", 30)?,
            }
        }
        "mdns-browse" => Command::MdnsBrowse {
            ifname: opts.ifname_or("awdl0")?,
            service: opts
                .take("--service")
                .unwrap_or_else(|| crate::mdns::DEFAULT_SERVICE.into()),
            duration: opts.seconds("--seconds", 30)?,
        },
        "set-channel" => Command::SetChannel {
            ifname: opts.ifname()?,
            freq: opts.freq()?,
        },
        "netif-cleanup" => Command::NetifCleanup {
            netif_name: opts.take("--netif-name").unwrap_or_else(|| "awdl0".into()),
            state_dir: opts.take("--state-dir"),
            sweep_signature: opts.flag("--sweep-signature"),
        },
        "serve" => {
            if !opts.flag("--stdio") {
                return Err("serve needs --stdio (the app talks over its pipes)".into());
            }
            Command::Serve {
                root: opts.take("--root").ok_or("--root is required")?,
                ifname: opts.take("--ifname").unwrap_or_else(|| "awdl0".into()),
            }
        }
        "pcap" => Command::Pcap {
            file: opts.take("--file").ok_or("--file is required")?,
            examples: opts
                .take("--examples")
                .map(|v| num(&v, "--examples"))
                .transpose()?
                .unwrap_or(20) as usize,
        },
        "sta-up" => Command::StaUp {
            ifname: opts.ifname()?,
            phy: opts.take("--phy").map(|v| num(&v, "--phy")).transpose()?,
        },
        "listen" => Command::Listen {
            ifname: opts.ifname()?,
            freq: opts.optional_freq()?,
            duration: opts.seconds("--seconds", 30)?,
            all_actions: opts.flag("--all-actions"),
        },
        "send-psf" => Command::SendPsf {
            ifname: opts.ifname()?,
            freq: opts.freq()?,
            duration: opts.seconds("--seconds", 5)?,
            name: opts.take("--name").unwrap_or_else(|| "awdl-lab".into()),
            all_actions: opts.flag("--all-actions"),
            metric: opts
                .take("--metric")
                .map(|v| num(&v, "--metric"))
                .transpose()?,
        },
        "teardown" => Command::Teardown {
            ifname: opts.ifname()?,
            sta: opts.take("--sta").unwrap_or_else(|| "wlan0".into()),
            wait: opts.seconds("--wait", 30)?,
            wifi_on: opts.flag("--wifi-on"),
        },
        other => return Err(format!("unknown command {other:?}")),
    };
    opts.finish()?;
    Ok(cmd)
}

fn parse_tcp_bench(rest: &[String]) -> Result<Command, String> {
    let (role, args) = rest.split_first().ok_or("tcp-bench needs recv or send")?;
    let mut opts = Opts::new(args)?;
    let cmd = match role.as_str() {
        "recv" => Command::TcpBench(TcpBench::Recv(TcpBenchRecv {
            bind_if: opts.iface("--bind-if")?,
            port: opts.port()?,
            out: opts.take("--out"),
            timeout: opts.seconds("--timeout", 60)?,
        })),
        "send" => {
            let bind_if = opts.iface("--bind-if")?;
            let to = opts.take("--to").ok_or("--to is required")?;
            if !to.contains('%') {
                return Err(format!(
                    "--to {to:?}: expected ADDR%IF (for example fe80::1%awdl0)"
                ));
            }
            let port = opts.port()?;
            let size = opts
                .take("--size")
                .map(|v| num_u64(&v, "--size"))
                .transpose()?;
            if size == Some(0) {
                return Err("--size must be at least 1".into());
            }
            let file = opts.take("--file");
            if size.is_some() == file.is_some() {
                return Err("tcp-bench send needs exactly one of --size and --file".into());
            }
            let seed = opts
                .take("--seed")
                .map(|v| num_u64(&v, "--seed"))
                .transpose()?
                .unwrap_or(TCP_BENCH_SEED);
            Command::TcpBench(TcpBench::Send(TcpBenchSend {
                bind_if,
                to,
                port,
                size,
                file,
                seed,
                timeout: opts.seconds("--timeout", 60)?,
            }))
        }
        other => return Err(format!("tcp-bench: expected recv or send, got {other:?}")),
    };
    opts.finish()?;
    Ok(cmd)
}

struct Opts(Vec<(String, Option<String>)>);

impl Opts {
    fn new(rest: &[String]) -> Result<Self, String> {
        let mut out = Vec::new();
        let mut it = rest.iter().peekable();
        while let Some(key) = it.next() {
            if !key.starts_with("--") {
                return Err(format!("unexpected argument {key:?}"));
            }
            let value = it.next_if(|v| !v.starts_with("--")).cloned();
            out.push((key.clone(), value));
        }
        Ok(Self(out))
    }

    fn take(&mut self, key: &str) -> Option<String> {
        let i = self.0.iter().position(|(k, v)| k == key && v.is_some())?;
        self.0.remove(i).1
    }

    /// Every value given for `key`, in order (for repeatable options).
    fn take_all(&mut self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i].0 == key && self.0[i].1.is_some() {
                if let Some(v) = self.0.remove(i).1 {
                    out.push(v);
                }
            } else {
                i += 1;
            }
        }
        out
    }

    fn flag(&mut self, key: &str) -> bool {
        match self.0.iter().position(|(k, v)| k == key && v.is_none()) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }

    fn ifname(&mut self) -> Result<String, String> {
        self.ifname_or_required()?
            .ok_or_else(|| "--ifname is required".into())
    }

    /// `--ifname`, or `default` when the option is absent.
    fn ifname_or(&mut self, default: &str) -> Result<String, String> {
        Ok(self.ifname_or_required()?.unwrap_or_else(|| default.into()))
    }

    fn ifname_or_required(&mut self) -> Result<Option<String>, String> {
        let Some(name) = self.take("--ifname") else {
            return Ok(None);
        };
        if name.is_empty() || name.len() > 15 || name.contains('/') {
            return Err(format!("bad interface name {name:?}"));
        }
        Ok(Some(name))
    }

    fn iface(&mut self, key: &str) -> Result<String, String> {
        let name = self.take(key).ok_or_else(|| format!("{key} is required"))?;
        if name.is_empty() || name.len() > 15 || name.contains('/') {
            return Err(format!("bad interface name {name:?}"));
        }
        Ok(name)
    }

    fn port(&mut self) -> Result<u16, String> {
        let p = self
            .take("--port")
            .ok_or("--port is required")?
            .parse::<u32>()
            .map_err(|_| "--port: not a number".to_string())?;
        if !(1..=65535).contains(&p) {
            return Err(format!("--port {p} is not in 1..=65535"));
        }
        Ok(p as u16)
    }

    fn freq(&mut self) -> Result<u32, String> {
        self.optional_freq()?
            .ok_or_else(|| "--freq is required (MHz)".into())
    }

    fn optional_freq(&mut self) -> Result<Option<u32>, String> {
        let Some(v) = self.take("--freq") else {
            return Ok(None);
        };
        let f = num(&v, "--freq")?;
        if !(2412..=5895).contains(&f) {
            return Err(format!("--freq {f} is not a 2.4/5 GHz channel in MHz"));
        }
        Ok(Some(f))
    }

    fn seconds(&mut self, key: &str, default: u64) -> Result<Duration, String> {
        let s = match self.take(key) {
            Some(v) => num(&v, key)?.into(),
            None => default,
        };
        Ok(Duration::from_secs(s))
    }

    fn finish(self) -> Result<(), String> {
        match self.0.first() {
            None => Ok(()),
            Some((k, _)) => Err(format!("unexpected or incomplete option {k}")),
        }
    }
}

fn num(v: &str, key: &str) -> Result<u32, String> {
    v.parse()
        .map_err(|_| format!("{key}: {v:?} is not a number"))
}

/// Decimal, or hexadecimal with a `0x` prefix (for TXT flags).
fn num_or_hex(v: &str, key: &str) -> Result<u32, String> {
    let (digits, radix) = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(rest) => (rest, 16),
        None => (v, 10),
    };
    u32::from_str_radix(digits, radix).map_err(|_| format!("{key}: {v:?} is not a number"))
}

fn num_u64(v: &str, key: &str) -> Result<u64, String> {
    v.parse()
        .map_err(|_| format!("{key}: {v:?} is not a number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Command, String> {
        parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn commands_parse() {
        assert_eq!(
            p("ibss-up --ifname awdl0 --freq 5745"),
            Ok(Command::IbssUp {
                ifname: "awdl0".into(),
                freq: 5745,
                phy: None,
                ssid: "awdl-lab".into(),
                wifi_off: false
            })
        );
        assert_eq!(
            p("listen --ifname awdl0 --all-actions --seconds 5"),
            Ok(Command::Listen {
                ifname: "awdl0".into(),
                freq: None,
                duration: Duration::from_secs(5),
                all_actions: true
            })
        );
        assert_eq!(
            p("set-country --alpha2 MY"),
            Ok(Command::SetCountry {
                alpha2: "MY".into()
            })
        );
        assert!(p("set-country --alpha2 my").is_err());
        assert_eq!(
            p("set-channel --ifname wlan0 --freq 5745"),
            Ok(Command::SetChannel {
                ifname: "wlan0".into(),
                freq: 5745
            })
        );
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx"),
            Ok(Command::MonSession {
                tx_name: Some(_),
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745"),
            Ok(Command::MonSession {
                tx_name: None,
                data: false,
                defer_timer_tx: false,
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data"),
            Ok(Command::MonSession { data: true, .. })
        ));
        assert_eq!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --netif"),
            Ok(Command::MonSession {
                ifname: "wlan0".into(),
                freq: 5745,
                duration: Duration::from_secs(30),
                tx_name: Some("awdl-lab".into()),
                data: true,
                defer_timer_tx: false,
                netif: true,
                netif_name: "awdl0".into(),
                state_dir: None,
                pace_budget: Some(crate::pacer::DEFAULT_DATA_BUDGET),
                trace_icmp: None,
                keepalive_ms: None,
                pace_airtime_us: None,
                pace_backpressure: true,
                pace_fair: true,
                pace_legacy: false,
                pace_aimd: false,
                presence_share: false,
            })
        );
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --no-pacing"),
            Ok(Command::MonSession {
                pace_budget: None,
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-budget 2"),
            Ok(Command::MonSession {
                pace_budget: Some(2),
                ..
            })
        ));
        assert!(p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-budget 0").is_err());
        assert!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-budget 2 --no-pacing")
                .is_err()
        );
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-airtime 4000"),
            Ok(Command::MonSession {
                pace_budget: None,
                pace_airtime_us: Some(4000),
                ..
            })
        ));
        assert!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-budget 2 --pace-airtime 4")
                .is_err()
        );
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --no-backpressure"),
            Ok(Command::MonSession {
                pace_backpressure: false,
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-legacy"),
            Ok(Command::MonSession {
                pace_fair: false,
                pace_backpressure: false,
                pace_legacy: true,
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --presence share"),
            Ok(Command::MonSession {
                presence_share: true,
                ..
            })
        ));
        assert!(p("mon-session --ifname wlan0 --freq 5745 --tx --data --presence both").is_err());
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --keepalive-ms 100"),
            Ok(Command::MonSession {
                keepalive_ms: Some(100),
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --keepalive-ms 10"),
            Ok(Command::MonSession {
                keepalive_ms: Some(10),
                ..
            })
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --keepalive-ms 1000"),
            Ok(Command::MonSession {
                keepalive_ms: Some(1000),
                ..
            })
        ));
        assert!(p("mon-session --ifname wlan0 --freq 5745 --tx --data --keepalive-ms 9").is_err());
        assert!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --keepalive-ms 1001").is_err()
        );
        assert!(p("mon-session --ifname wlan0 --freq 5745 --tx --keepalive-ms 100").is_err());
        assert!(p("mon-session --ifname wlan0 --freq 5745 --data --keepalive-ms 100").is_err());
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --pace-aimd"),
            Ok(Command::MonSession {
                pace_aimd: true,
                ..
            })
        ));
        assert!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --no-pacing --no-backpressure")
                .is_err()
        );
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --netif --netif-name tap9"),
            Ok(Command::MonSession {
                netif_name,
                ..
            }) if netif_name == "tap9"
        ));
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --trace-icmp /tmp/t"),
            Ok(Command::MonSession {
                trace_icmp: Some(path),
                ..
            }) if path == "/tmp/t"
        ));
        assert!(p("mon-session --ifname wlan0 --freq 5745 --tx --data --trace-icmp").is_err());
        assert!(p("mon-session --ifname wlan0 --freq 5745 --netif").is_err());
        assert!(p("mon-session --ifname wlan0 --freq 5745 --tx --netif").is_err());
        assert!(matches!(
            p("pcap --file x.pcap"),
            Ok(Command::Pcap { examples: 20, .. })
        ));
        assert_eq!(
            p("sta-up --ifname awdl0"),
            Ok(Command::StaUp {
                ifname: "awdl0".into(),
                phy: None
            })
        );
        assert!(matches!(
            p("listen --ifname awdl0 --freq 5745"),
            Ok(Command::Listen {
                freq: Some(5745),
                ..
            })
        ));
        assert!(matches!(
            p("teardown --ifname awdl0"),
            Ok(Command::Teardown { wait, .. }) if wait == Duration::from_secs(30)
        ));
        assert_eq!(
            p("mdns-advertise"),
            Ok(Command::MdnsAdvertise {
                ifname: "awdl0".into(),
                service: "_openawdl-test._tcp".into(),
                instance: None,
                host: None,
                port: 12345,
                txt: vec![],
                airdrop: false,
                flags: crate::mdns::DEFAULT_AIRDROP_FLAGS,
                duration: Duration::from_secs(30),
            })
        );
        assert_eq!(
            p("mdns-advertise --instance Phone --port 7000 --txt a=1 --txt b=2 --seconds 5"),
            Ok(Command::MdnsAdvertise {
                ifname: "awdl0".into(),
                service: "_openawdl-test._tcp".into(),
                instance: Some("Phone".into()),
                host: None,
                port: 7000,
                txt: vec!["a=1".into(), "b=2".into()],
                airdrop: false,
                flags: crate::mdns::DEFAULT_AIRDROP_FLAGS,
                duration: Duration::from_secs(5),
            })
        );
        assert_eq!(
            p("mdns-advertise --airdrop --seconds 7"),
            Ok(Command::MdnsAdvertise {
                ifname: "awdl0".into(),
                service: "_openawdl-test._tcp".into(),
                instance: None,
                host: None,
                port: 8770,
                txt: vec![],
                airdrop: true,
                flags: crate::mdns::DEFAULT_AIRDROP_FLAGS,
                duration: Duration::from_secs(7),
            })
        );
        assert!(matches!(
            p("mdns-advertise --airdrop --instance 0123456789ab --flags 0x89 --port 9000"),
            Ok(Command::MdnsAdvertise {
                airdrop: true,
                port: 9000,
                flags: 0x89,
                ..
            })
        ));
        assert!(p("mdns-advertise --airdrop --txt a=1").is_err());
        assert!(p("mdns-advertise --airdrop --service _x._tcp").is_err());
        assert!(p("mdns-advertise --flags 1").is_err());
        assert_eq!(
            p("mdns-browse --service _x._udp --seconds 2"),
            Ok(Command::MdnsBrowse {
                ifname: "awdl0".into(),
                service: "_x._udp".into(),
                duration: Duration::from_secs(2),
            })
        );
        assert_eq!(
            p("netif-cleanup"),
            Ok(Command::NetifCleanup {
                netif_name: "awdl0".into(),
                state_dir: None,
                sweep_signature: false,
            })
        );
        assert_eq!(
            p("netif-cleanup --netif-name tap9 --state-dir /tmp/x --sweep-signature"),
            Ok(Command::NetifCleanup {
                netif_name: "tap9".into(),
                state_dir: Some("/tmp/x".into()),
                sweep_signature: true,
            })
        );
        assert!(matches!(
            p("mon-session --ifname wlan0 --freq 5745 --tx --data --netif --state-dir /tmp/x"),
            Ok(Command::MonSession {
                state_dir: Some(dir),
                ..
            }) if dir == "/tmp/x"
        ));
    }

    #[test]
    fn mdns_options_are_validated() {
        assert!(p("mdns-advertise --port 70000").is_err());
        assert!(p("mdns-advertise --port x").is_err());
        assert!(p("mdns-advertise --ifname a/b").is_err());
        assert!(p("mdns-browse --bogus 1").is_err());
    }

    #[test]
    fn tcp_bench_parses_both_roles() {
        assert_eq!(
            p("tcp-bench recv --bind-if awdl0 --port 9200 --out /tmp/x --timeout 90"),
            Ok(Command::TcpBench(TcpBench::Recv(TcpBenchRecv {
                bind_if: "awdl0".into(),
                port: 9200,
                out: Some("/tmp/x".into()),
                timeout: Duration::from_secs(90),
            })))
        );
        assert_eq!(
            p("tcp-bench send --bind-if awdl0 --to fe80::1%awdl0 --port 9200 --size 1048576"),
            Ok(Command::TcpBench(TcpBench::Send(TcpBenchSend {
                bind_if: "awdl0".into(),
                to: "fe80::1%awdl0".into(),
                port: 9200,
                size: Some(1_048_576),
                file: None,
                seed: TCP_BENCH_SEED,
                timeout: Duration::from_secs(60),
            })))
        );
        assert!(matches!(
            p("tcp-bench send --bind-if awdl0 --to fe80::1%awdl0 --port 1 --file f --seed 9"),
            Ok(Command::TcpBench(TcpBench::Send(TcpBenchSend {
                file: Some(_),
                seed: 9,
                ..
            })))
        ));
        assert!(p("tcp-bench").is_err());
        assert!(p("tcp-bench recv --bind-if awdl0").is_err());
        assert!(p("tcp-bench recv --bind-if awdl0 --port 0").is_err());
        assert!(p("tcp-bench recv --bind-if awdl0 --port 70000").is_err());
        assert!(p("tcp-bench send --bind-if awdl0 --to fe80::1 --port 1 --size 1").is_err());
        assert!(p("tcp-bench send --bind-if awdl0 --to fe80::1%awdl0 --port 1").is_err());
        assert!(
            p("tcp-bench send --bind-if awdl0 --to fe80::1%awdl0 --port 1 --size 1 --file f")
                .is_err()
        );
        assert!(p("tcp-bench send --bind-if awdl0 --to fe80::1%awdl0 --port 1 --size 0").is_err());
    }

    #[test]
    fn required_and_unknown_options_are_errors() {
        assert!(p("ibss-up --ifname awdl0").is_err());
        assert!(p("ibss-up --freq 5745").is_err());
        assert!(p("send-psf --ifname awdl0 --freq 99").is_err());
        assert!(p("listen --ifname awdl0 --bogus 1").is_err());
        assert!(p("listen --ifname").is_err());
        assert!(p("teardown --ifname a/b").is_err());
        assert!(p("frobnicate").is_err());
        assert!(p("").is_err());
    }
}
