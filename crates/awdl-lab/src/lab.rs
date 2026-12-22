//! The experiments. Each prints what it did and what the kernel answered.
//!
//! Evidence levels: a kernel/driver success or a TX-status ACK is at most E3
//! ("driver reported success"). Nothing here observes the air independently.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process;
use std::time::{Duration, Instant};

use awdl_nl80211::ops::{
    Bss, BssStatus, Event, IFTYPE_ADHOC, IFTYPE_MONITOR, IFTYPE_STATION, Interface, attr, cmd,
    frame_cookie,
};
use awdl_nl80211::{Client, Error};
use owly_awdl::{
    Action, BSSID, Channel, Config, Input, MacAddr, Node, Presence, RadioConstraints, Time,
};

use crate::args::Command;
use crate::describe::{describe, kind, short_mac, transmitter};

type Res<T = ()> = Result<T, String>;

/// Action frames, vendor-specific category with Apple's OUI.
const STYPE_ACTION: u16 = 0x00d0;
const AWDL_MATCH: [u8; 4] = [0x7f, 0x00, 0x17, 0xf2];

/// Runs one command.
pub fn run(command: Command) -> Res {
    // The mDNS tools work on an existing `awdl0` and need no nl80211.
    let command = match command {
        Command::MdnsAdvertise {
            ifname,
            service,
            instance,
            host,
            port,
            txt,
            airdrop,
            flags,
            duration,
        } => {
            let addr = crate::mdns::link_local_addr(&ifname)?;
            let ad = if airdrop {
                let airdrop = crate::mdns::Airdrop::new(
                    instance.as_deref(),
                    host.as_deref(),
                    port,
                    flags,
                    addr,
                    &txt,
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "mdns: AirDrop instance {} flags {:#x} (Owly record definitions)",
                    airdrop.instance(),
                    airdrop.flags()
                );
                crate::mdns::Advertisement::Airdrop(airdrop)
            } else {
                let service = crate::mdns::Service::new(
                    &service,
                    instance.as_deref().unwrap_or("OpenAWDL test"),
                    host.as_deref(),
                    port,
                    txt,
                    addr,
                )
                .map_err(|e| e.to_string())?;
                crate::mdns::Advertisement::Test(service)
            };
            return crate::mdns::advertise(&ifname, ad, duration.as_secs());
        }
        Command::MdnsBrowse {
            ifname,
            service,
            duration,
        } => return crate::mdns::browse(&ifname, &service, duration.as_secs()),
        other => other,
    };
    // netif-cleanup is pure rtnetlink: it must work without nl80211, and on
    // a device where a killed session left only rules behind.
    if let Command::NetifCleanup {
        netif_name,
        state_dir,
        sweep_signature,
    } = &command
    {
        return netif_cleanup(netif_name, state_dir.as_deref(), *sweep_signature);
    }
    let mut c = Client::connect().map_err(|e| format!("nl80211: {e}"))?;
    match command {
        Command::Status => status(&mut c),
        Command::IbssUp {
            ifname,
            freq,
            phy,
            ssid,
            wifi_off,
        } => ibss_up(&mut c, &ifname, freq, phy, &ssid, wifi_off),
        Command::StaUp { ifname, phy } => sta_up(&mut c, &ifname, phy),
        Command::SetChannel { ifname, freq } => set_channel(&mut c, &ifname, freq),
        Command::SetCountry { alpha2 } => set_country(&mut c, &alpha2),
        Command::MonSession {
            ifname,
            freq,
            duration,
            tx_name,
            data,
            netif,
            netif_name,
            state_dir,
            defer_timer_tx,
            pace_budget,
            trace_icmp,
            keepalive_ms,
            pace_airtime_us,
            pace_backpressure,
            pace_fair,
            pace_legacy,
            pace_aimd,
            presence_share,
        } => {
            // `--trace-icmp` wins; the environment is the fallback so a lab
            // script can arm the trace without editing the command line.
            let trace_icmp = trace_icmp.or_else(|| {
                std::env::var("AWDL_TRACE_ICMP")
                    .ok()
                    .filter(|p| !p.is_empty())
            });
            let iface = require(&mut c, &ifname)?;
            if iface.iftype != Some(IFTYPE_MONITOR) {
                return Err(format!(
                    "{ifname} is {}, not MONITOR",
                    iftype_name(iface.iftype)
                ));
            }
            let mac = iface.mac.ok_or("interface has no MAC")?;
            // Setting the channel also (re)creates the kernel's TX helper vdev.
            set_channel(&mut c, &ifname, freq)?;
            if tx_name.is_some() {
                require_tx_carrier(&ifname)?;
            }
            let tx_errors_path = pace_aimd.then(|| {
                std::path::PathBuf::from(format!("/sys/class/net/{ifname}/statistics/tx_errors"))
            });
            crate::monitor::session(crate::monitor::MonOpts {
                ifindex: iface.ifindex,
                monitor_mac: mac,
                freq,
                duration,
                tx_name,
                data,
                netif,
                netif_name,
                state_dir: state_dir.map(std::path::PathBuf::from),
                defer_timer_tx,
                pace_budget,
                trace_icmp,
                keepalive_ms,
                pace_airtime_us,
                pace_backpressure,
                pace_fair,
                pace_legacy,
                pace_aimd,
                presence_share,
                tx_errors_path,
            })
        }
        Command::Pcap { .. } => Err("pcap is handled before connecting".into()),
        Command::MdnsAdvertise { .. } | Command::MdnsBrowse { .. } => {
            Err("mDNS is handled before connecting".into())
        }
        Command::TcpBench(_) => Err("tcp-bench is handled before connecting".into()),
        Command::Listen {
            ifname,
            freq,
            duration,
            all_actions,
        } => session(
            &mut c,
            SessionOpts {
                ifname: &ifname,
                freq,
                duration,
                all_actions,
                tx_name: None,
                metric: None,
            },
        ),
        Command::SendPsf {
            ifname,
            freq,
            duration,
            name,
            all_actions,
            metric,
        } => session(
            &mut c,
            SessionOpts {
                ifname: &ifname,
                freq: Some(freq),
                duration,
                all_actions,
                tx_name: Some(&name),
                metric,
            },
        ),
        Command::Teardown {
            ifname,
            sta,
            wait,
            wifi_on,
        } => teardown(&mut c, &ifname, &sta, wait, wifi_on),
        Command::NetifCleanup { .. } => unreachable!("handled before the nl80211 client"),
        Command::Serve { .. } => unreachable!("serve is handled before the nl80211 client"),
    }
}

/// The idempotent recovery path for what a SIGKILL leaves behind: replay the
/// ownership journal and delete only entries whose exact live object still
/// matches. `--sweep-signature` is the explicit emergency fallback.
fn netif_cleanup(name: &str, state_dir: Option<&str>, sweep_signature: bool) -> Res {
    let dir = state_dir
        .map(std::path::PathBuf::from)
        .unwrap_or_else(crate::netif::default_state_dir);
    let cleanup = crate::netif::cleanup(name, &dir, sweep_signature)
        .map_err(|e| format!("netif cleanup {name}: {e}"))?;
    println!(
        "netif cleanup: removed {} entry(ies), {} missing, {} mismatched, {} failed",
        cleanup.removed, cleanup.missing, cleanup.mismatched, cleanup.failed
    );
    if cleanup.failed > 0 {
        return Err(format!(
            "netif cleanup: {} entry(ies) could not be removed",
            cleanup.failed
        ));
    }
    Ok(())
}

fn kerr(what: &str) -> impl Fn(Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

pub(crate) fn interfaces(c: &mut Client) -> Res<Vec<Interface>> {
    let bodies = c
        .request(cmd::GET_INTERFACE, true, &[])
        .map_err(kerr("GET_INTERFACE"))?;
    let mut out = Vec::new();
    for b in &bodies {
        if let Some(i) = Interface::parse(b).map_err(|_| "GET_INTERFACE: malformed reply")? {
            out.push(i);
        }
    }
    Ok(out)
}

fn find(c: &mut Client, ifname: &str) -> Res<Option<Interface>> {
    Ok(interfaces(c)?.into_iter().find(|i| i.name == ifname))
}

fn require(c: &mut Client, ifname: &str) -> Res<Interface> {
    find(c, ifname)?.ok_or_else(|| format!("no interface {ifname}"))
}

fn bss_of(c: &mut Client, ifindex: u32) -> Res<Vec<Bss>> {
    let bodies = c
        .request(
            cmd::GET_SCAN,
            true,
            &[(attr::IFINDEX, &ifindex.to_ne_bytes())],
        )
        .map_err(kerr("GET_SCAN"))?;
    Ok(bodies
        .iter()
        .filter_map(|b| Bss::parse(b).ok().flatten())
        .filter(|b| b.status.is_some())
        .collect())
}

fn iftype_name(t: Option<u32>) -> String {
    t.map_or("?".into(), |t| awdl_nl80211::iftype_name(t as u16))
}

fn status(c: &mut Client) -> Res {
    for i in interfaces(c)? {
        println!(
            "{} ifindex={} type={} phy={} mac={}",
            i.name,
            i.ifindex,
            iftype_name(i.iftype),
            i.wiphy.map_or("?".into(), |w| w.to_string()),
            i.mac.map_or("?".into(), short_mac),
        );
        for b in bss_of(c, i.ifindex)? {
            println!(
                "  bss={} freq={} status={:?}",
                short_mac(b.bssid),
                b.freq.map_or("?".into(), |f| f.to_string()),
                b.status.unwrap_or(BssStatus::Other(u32::MAX)),
            );
        }
    }
    Ok(())
}

/// Turns Android Wi-Fi on or off through the framework.
fn android_wifi(enabled: bool) -> Res {
    let state = if enabled { "enabled" } else { "disabled" };
    println!("cmd wifi set-wifi-enabled {state}");
    let st = process::Command::new("cmd")
        .args(["wifi", "set-wifi-enabled", state])
        .status()
        .map_err(|e| format!("cmd wifi: {e}"))?;
    if !st.success() {
        return Err(format!("cmd wifi set-wifi-enabled {state} failed: {st}"));
    }
    Ok(())
}

/// Waits until no interface is associated to a BSS.
fn wait_unassociated(c: &mut Client, wait: Duration) -> Res {
    let deadline = Instant::now() + wait;
    loop {
        let mut associated = Vec::new();
        for i in interfaces(c)? {
            if bss_of(c, i.ifindex)?
                .iter()
                .any(|b| b.status == Some(BssStatus::Associated))
            {
                associated.push(i.name);
            }
        }
        if associated.is_empty() {
            println!("  no interface associated");
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("still associated: {associated:?}"));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn ibss_up(
    c: &mut Client,
    ifname: &str,
    freq: u32,
    phy: Option<u32>,
    ssid: &str,
    wifi_off: bool,
) -> Res {
    let existing = interfaces(c)?;
    if existing.iter().any(|i| i.name == ifname) {
        return Err(format!("{ifname} already exists; run teardown first"));
    }
    if wifi_off {
        android_wifi(false)?;
        if let Err(e) = wait_unassociated(c, Duration::from_secs(15)) {
            let _ = android_wifi(true);
            return Err(e);
        }
    }
    let result = create_and_join(c, &existing, ifname, freq, phy, ssid);
    if result.is_err() && wifi_off {
        let _ = android_wifi(true);
    }
    result
}

fn pick_phy(existing: &[Interface], phy: Option<u32>) -> Res<u32> {
    match phy {
        Some(p) => Ok(p),
        None => existing
            .iter()
            .find(|i| i.name == "wlan0")
            .or(existing.first())
            .and_then(|i| i.wiphy)
            .ok_or_else(|| "no wiphy found; pass --phy".into()),
    }
}

/// `NEW_INTERFACE`; returns what the driver actually created.
fn create_iface(c: &mut Client, phy: u32, ifname: &str, iftype: u32) -> Res<Interface> {
    let mut name = ifname.as_bytes().to_vec();
    name.push(0);
    println!(
        "NEW_INTERFACE phy={phy} ifname={ifname} type={}",
        iftype_name(Some(iftype))
    );
    let replies = c
        .request(
            cmd::NEW_INTERFACE,
            false,
            &[
                (attr::WIPHY, &phy.to_ne_bytes()),
                (attr::IFNAME, &name),
                (attr::IFTYPE, &iftype.to_ne_bytes()),
            ],
        )
        .map_err(kerr("NEW_INTERFACE"))?;
    let created = match replies
        .iter()
        .find_map(|b| Interface::parse(b).ok().flatten())
    {
        Some(i) => i,
        None => require(c, ifname)?,
    };
    println!(
        "  created ifindex={} type={} mac={}",
        created.ifindex,
        iftype_name(created.iftype),
        created.mac.map_or("?".into(), short_mac)
    );
    Ok(created)
}

pub(crate) fn link_up(ifname: &str) -> Res {
    println!("ip link set {ifname} up");
    let st = process::Command::new("ip")
        .args(["link", "set", ifname, "up"])
        .status()
        .map_err(|e| format!("ip: {e}"))?;
    if !st.success() {
        return Err(format!("ip link set up failed: {st}"));
    }
    Ok(())
}

pub(crate) fn set_channel(c: &mut Client, ifname: &str, freq: u32) -> Res {
    let iface = require(c, ifname)?;
    // On the patched kernel this also removes and re-creates the TX helper
    // vdev, so the time is the whole channel change.
    let t0 = std::time::Instant::now();
    c.request(
        cmd::SET_WIPHY,
        false,
        &[
            (attr::IFINDEX, &iface.ifindex.to_ne_bytes()),
            (attr::WIPHY_FREQ, &freq.to_ne_bytes()),
        ],
    )
    .map_err(kerr("SET_WIPHY"))?;
    println!(
        "RESULT set-channel: {ifname} ({}) on {freq} MHz in {} ms",
        iftype_name(iface.iftype),
        t0.elapsed().as_millis()
    );
    Ok(())
}

/// nl80211 REQ_SET_REG with a cellular-base hint: qcacld's reg notifier
/// passes only that kind of user hint to its regulatory component.
pub(crate) fn set_country(c: &mut Client, alpha2: &str) -> Res {
    const CMD_REQ_SET_REG: u8 = 27;
    const ATTR_REG_ALPHA2: u16 = 33;
    const ATTR_USER_REG_HINT_TYPE: u16 = 154;
    const USER_REG_HINT_CELL_BASE: u32 = 1;
    let mut a = alpha2.as_bytes().to_vec();
    a.push(0);
    c.request(
        CMD_REQ_SET_REG,
        false,
        &[
            (ATTR_REG_ALPHA2, &a),
            (
                ATTR_USER_REG_HINT_TYPE,
                &USER_REG_HINT_CELL_BASE.to_ne_bytes(),
            ),
        ],
    )
    .map_err(kerr("REQ_SET_REG"))?;
    println!("RESULT set-country: {alpha2} requested");
    Ok(())
}

/// A second, unassociated STATION interface for AWDL frames, leaving wlan0
/// alone. Needs the patched kernel (CONFIG_CFG80211_AWDL_MGMT_TX) to send.
fn sta_up(c: &mut Client, ifname: &str, phy: Option<u32>) -> Res {
    let existing = interfaces(c)?;
    if existing.iter().any(|i| i.name == ifname) {
        return Err(format!("{ifname} already exists; run teardown first"));
    }
    let phy = pick_phy(&existing, phy)?;
    let created = create_iface(c, phy, ifname, IFTYPE_STATION)?;
    if let Err(e) = link_up(ifname) {
        eprintln!("error: {e}; rolling back");
        let _ = delete(c, &created);
        return Err(e);
    }
    println!("RESULT sta-up: {ifname} is up (unassociated STATION)");
    Ok(())
}

fn create_and_join(
    c: &mut Client,
    existing: &[Interface],
    ifname: &str,
    freq: u32,
    phy: Option<u32>,
    ssid: &str,
) -> Res {
    let phy = pick_phy(existing, phy)?;
    c.join_group("mlme").map_err(kerr("join mlme group"))?;
    let created = create_iface(c, phy, ifname, IFTYPE_ADHOC)?;

    // qcacld may create a different type than asked (seen: STATION).
    // Try switching it while it is still down.
    let result = make_adhoc(c, &created).and_then(|()| join(c, &created, freq, ssid));
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("error: {e}; rolling back");
            let _ = delete(c, &created);
            Err(e)
        }
    }
}

fn make_adhoc(c: &mut Client, created: &Interface) -> Res {
    if created.iftype == Some(IFTYPE_ADHOC) {
        return Ok(());
    }
    println!(
        "  driver created {} instead of ADHOC; SET_INTERFACE type=ADHOC",
        iftype_name(created.iftype)
    );
    c.request(
        cmd::SET_INTERFACE,
        false,
        &[
            (attr::IFINDEX, &created.ifindex.to_ne_bytes()),
            (attr::IFTYPE, &IFTYPE_ADHOC.to_ne_bytes()),
        ],
    )
    .map_err(kerr("SET_INTERFACE"))?;
    let now = require(c, &created.name)?;
    println!(
        "  SET_INTERFACE accepted; type now {} mac={}",
        iftype_name(now.iftype),
        now.mac.map_or("?".into(), short_mac)
    );
    if now.iftype != Some(IFTYPE_ADHOC) {
        return Err("interface is still not ADHOC".into());
    }
    Ok(())
}

fn join(c: &mut Client, iface: &Interface, freq: u32, ssid: &str) -> Res {
    link_up(&iface.name)?;

    println!(
        "JOIN_IBSS freq={freq} bssid={} fixed ssid={ssid:?}",
        fmt_mac(BSSID.0)
    );
    let idx = iface.ifindex.to_ne_bytes();
    c.request(
        cmd::JOIN_IBSS,
        false,
        &[
            (attr::IFINDEX, &idx),
            (attr::SSID, ssid.as_bytes()),
            (attr::WIPHY_FREQ, &freq.to_ne_bytes()),
            (attr::MAC, &BSSID.0),
            (attr::FREQ_FIXED, &[]),
        ],
    )
    .map_err(kerr("JOIN_IBSS"))?;
    println!("  JOIN_IBSS accepted (E3: kernel/driver returned success)");

    // The driver reports the cell it joined with an mlme JOIN_IBSS event.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut event_bssid = None;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match c.next_event(left).map_err(kerr("event"))? {
            Some(body) => {
                if let Ok(Event::JoinIbss { ifindex, bssid }) = Event::parse(&body)
                    && ifindex.is_none_or(|i| i == iface.ifindex)
                {
                    event_bssid = bssid;
                    break;
                }
            }
            None => break,
        }
    }
    match event_bssid {
        Some(b) => println!("  JOIN_IBSS event bssid={}", bssid_verdict(b)),
        None => println!("  no JOIN_IBSS event within 10 s"),
    }
    let joined: Vec<_> = bss_of(c, iface.ifindex)?
        .into_iter()
        .filter(|b| b.status == Some(BssStatus::IbssJoined))
        .collect();
    for b in &joined {
        println!(
            "  scan table: IBSS_JOINED bssid={} freq={}",
            bssid_verdict(b.bssid),
            b.freq.map_or("?".into(), |f| f.to_string())
        );
    }
    if joined.is_empty() {
        println!("  scan table: no IBSS_JOINED entry");
    }
    let ok = event_bssid == Some(BSSID.0) || joined.iter().any(|b| b.bssid == BSSID.0);
    println!(
        "RESULT B1: {}",
        if ok {
            "driver reports the fixed AWDL BSSID (E3)"
        } else {
            "fixed AWDL BSSID not reported"
        }
    );
    Ok(())
}

fn fmt_mac(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn bssid_verdict(b: [u8; 6]) -> String {
    if b == BSSID.0 {
        format!("{} (AWDL, as requested)", fmt_mac(b))
    } else {
        format!("{} (NOT the AWDL BSSID)", short_mac(b))
    }
}

/// What a session does besides listening.
pub struct SessionOpts<'a> {
    pub ifname: &'a str,
    /// Keep the radio on this channel with remain-on-channel.
    pub freq: Option<u32>,
    pub duration: Duration,
    pub all_actions: bool,
    /// Run an owly-awdl node and transmit its PSFs/MIFs, with this host name.
    pub tx_name: Option<&'a str>,
    /// Rewrite the election metric in transmitted frames.
    pub metric: Option<u32>,
}

/// Longest remain-on-channel requested at once (the Poco allows 5000 ms).
const ROC_MS: u32 = 5000;

/// Keeps one remain-on-channel running, renewing it when it ends.
struct Roc {
    ifindex: u32,
    freq: u32,
    cookie: Option<u64>,
    renew_at: Instant,
    requests: u32,
    errors: BTreeMap<String, u32>,
}

impl Roc {
    fn new(ifindex: u32, freq: u32) -> Self {
        Self {
            ifindex,
            freq,
            cookie: None,
            renew_at: Instant::now(),
            requests: 0,
            errors: BTreeMap::new(),
        }
    }

    fn tick(&mut self, c: &mut Client) {
        if Instant::now() < self.renew_at {
            return;
        }
        self.requests += 1;
        match c.request(
            cmd::REMAIN_ON_CHANNEL,
            false,
            &[
                (attr::IFINDEX, &self.ifindex.to_ne_bytes()),
                (attr::WIPHY_FREQ, &self.freq.to_ne_bytes()),
                (attr::DURATION, &ROC_MS.to_ne_bytes()),
            ],
        ) {
            Ok(replies) => {
                self.cookie = replies.iter().find_map(|b| frame_cookie(b).ok().flatten());
                // Renewed early on the driver's "ended" event; this is the fallback.
                self.renew_at = Instant::now() + Duration::from_millis(u64::from(ROC_MS) + 250);
            }
            Err(e) => {
                *self.errors.entry(e.to_string()).or_default() += 1;
                self.renew_at = Instant::now() + Duration::from_millis(200);
            }
        }
    }

    fn ended(&mut self, cookie: Option<u64>) {
        if cookie.is_some() && cookie == self.cookie {
            self.cookie = None;
            self.renew_at = Instant::now();
        }
    }

    fn cancel(&mut self, c: &mut Client) {
        if let Some(cookie) = self.cookie.take() {
            let _ = c.request(
                cmd::CANCEL_REMAIN_ON_CHANNEL,
                false,
                &[
                    (attr::IFINDEX, &self.ifindex.to_ne_bytes()),
                    (attr::COOKIE, &cookie.to_ne_bytes()),
                ],
            );
        }
    }
}

/// Transmit-side bookkeeping.
#[derive(Default)]
struct TxStats {
    sent: BTreeMap<&'static str, u32>,
    errors: BTreeMap<String, u32>,
    pending: HashMap<u64, &'static str>,
    acked: u32,
    not_acked: u32,
    unmatched: u32,
    metric_rewrites: u64,
}

fn session(c: &mut Client, o: SessionOpts) -> Res {
    let iface = require(c, o.ifname)?;
    let mac = iface.mac.ok_or("interface has no MAC")?;
    c.join_group("mlme").map_err(kerr("join mlme group"))?;

    let pattern: &[u8] = if o.all_actions { &[] } else { &AWDL_MATCH };
    c.request(
        cmd::REGISTER_FRAME,
        false,
        &[
            (attr::IFINDEX, &iface.ifindex.to_ne_bytes()),
            (attr::FRAME_TYPE, &STYPE_ACTION.to_ne_bytes()),
            (attr::FRAME_MATCH, pattern),
        ],
    )
    .map_err(kerr("REGISTER_FRAME"))?;
    println!(
        "{} type={} mac={}: REGISTER_FRAME action match={pattern:02x?}",
        o.ifname,
        iftype_name(iface.iftype),
        short_mac(mac)
    );

    let start = Instant::now();
    let now = || Time(start.elapsed().as_micros() as u64);
    let deadline = start + o.duration;
    let mut roc = o.freq.map(|f| Roc::new(iface.ifindex, f));
    let mut node = match (o.tx_name, o.freq) {
        (Some(name), Some(freq)) => {
            let channel = Channel::from_freq_mhz(freq).ok_or("--freq is not a channel")?;
            let radio = RadioConstraints {
                channel,
                presence: Presence::Fixed,
            };
            Some(Node::new(Config::new(MacAddr(mac), name, radio), now()))
        }
        (Some(_), None) => return Err("transmitting needs --freq".into()),
        _ => None,
    };
    println!(
        "session {} s, roc={} tx={}",
        o.duration.as_secs(),
        o.freq.map_or("off".into(), |f| format!("{f} MHz")),
        node.is_some()
    );

    let mut rx_kinds: BTreeMap<&str, u32> = BTreeMap::new();
    let mut senders = BTreeSet::new();
    let mut tx = TxStats::default();
    let mut next_timer = now();
    let idx = iface.ifindex.to_ne_bytes();

    while Instant::now() < deadline {
        if let Some(r) = roc.as_mut() {
            r.tick(c);
        }
        let mut actions: Vec<Action> = Vec::new();
        if let Some(n) = node.as_mut()
            && now() >= next_timer
        {
            actions.extend(n.handle(Input::Timer(now())));
        }

        let wait = Duration::from_micros(next_timer.since(now()).clamp(1_000, 100_000));
        if let Some(body) = c.next_event(wait).map_err(kerr("event"))? {
            match Event::parse(&body) {
                Ok(Event::Frame {
                    ifindex,
                    freq,
                    signal_dbm,
                    frame,
                }) if ifindex.is_none_or(|i| i == iface.ifindex) => {
                    *rx_kinds.entry(kind(&frame)).or_default() += 1;
                    if let Some(src) = transmitter(&frame) {
                        senders.insert(src[5]);
                    }
                    println!(
                        "+{:.3}s rx freq={} rssi={} {}",
                        start.elapsed().as_secs_f64(),
                        freq.map_or("?".into(), |f| f.to_string()),
                        signal_dbm.map_or("?".into(), |s| s.to_string()),
                        describe(&frame)
                    );
                    if let Some(n) = node.as_mut() {
                        actions.extend(n.handle(Input::Frame {
                            rx_time: now(),
                            rssi: signal_dbm.and_then(|s| i8::try_from(s).ok()),
                            bytes: &frame,
                        }));
                    }
                }
                Ok(Event::TxStatus { cookie, ack, .. }) => {
                    match cookie.and_then(|k| tx.pending.remove(&k)) {
                        Some(_) if ack => tx.acked += 1,
                        Some(_) => tx.not_acked += 1,
                        None => tx.unmatched += 1,
                    }
                }
                Ok(Event::RocEnded { cookie, .. }) => {
                    if let Some(r) = roc.as_mut() {
                        r.ended(cookie);
                    }
                }
                _ => {}
            }
        }

        for a in actions {
            match a {
                Action::Transmit { frame, .. } if frame.is_action() => {
                    if transmitter(&frame.bytes) != Some(mac) {
                        return Err("owly-awdl frame source differs from interface MAC".into());
                    }
                    let k = kind(&frame.bytes);
                    let mut bytes = frame.bytes.clone();
                    if let Some(m) = o.metric {
                        tx.metric_rewrites += crate::metric::override_metric(&mut bytes, m) as u64;
                    }
                    let freq = o.freq.unwrap_or_default().to_ne_bytes();
                    match c.request(
                        cmd::FRAME,
                        false,
                        &[
                            (attr::IFINDEX, &idx),
                            (attr::WIPHY_FREQ, &freq),
                            (attr::OFFCHANNEL_TX_OK, &[]),
                            (attr::FRAME, &bytes),
                        ],
                    ) {
                        Ok(replies) => {
                            *tx.sent.entry(k).or_default() += 1;
                            if let Some(cookie) =
                                replies.iter().find_map(|b| frame_cookie(b).ok().flatten())
                            {
                                tx.pending.insert(cookie, k);
                            }
                        }
                        Err(e) => *tx.errors.entry(format!("{k}: {e}")).or_default() += 1,
                    }
                }
                Action::ArmTimer(at) => next_timer = at,
                _ => {}
            }
        }
    }

    // Late TX status, then stop the remain-on-channel.
    let drain_until = Instant::now() + Duration::from_secs(1);
    while let Some(left) = drain_until.checked_duration_since(Instant::now()) {
        match c.next_event(left).map_err(kerr("event"))? {
            Some(body) => {
                if let Ok(Event::TxStatus { cookie, ack, .. }) = Event::parse(&body) {
                    match cookie.and_then(|k| tx.pending.remove(&k)) {
                        Some(_) if ack => tx.acked += 1,
                        Some(_) => tx.not_acked += 1,
                        None => tx.unmatched += 1,
                    }
                }
            }
            None => break,
        }
    }
    if let Some(r) = roc.as_mut() {
        r.cancel(c);
        println!("roc: {} requests, errors {:?}", r.requests, r.errors);
    }

    let rx_total: u32 = rx_kinds.values().sum();
    println!(
        "RESULT RX: {rx_total} frames {rx_kinds:?} from {} transmitters (E3: delivered by the driver)",
        senders.len()
    );
    if node.is_some() {
        let total: u32 = tx.sent.values().sum();
        println!("sent (kernel accepted): {total} {:?}", tx.sent);
        for (e, n) in &tx.errors {
            println!("rejected: {n} x {e}");
        }
        if let Some(m) = o.metric {
            println!(
                "election metric overridden to {m} in {} TLVs",
                tx.metric_rewrites
            );
        }
        println!(
            "tx status: ack={} no_ack={} missing={} unmatched={}",
            tx.acked,
            tx.not_acked,
            tx.pending.len(),
            tx.unmatched
        );
        println!(
            "RESULT TX: {} (E3 at most: driver report; no independent receiver)",
            if total > 0 && tx.acked > 0 {
                "kernel accepted and driver reported TX"
            } else if total > 0 {
                "kernel accepted; driver reported no successful TX"
            } else {
                "kernel rejected every frame"
            }
        );
    }
    Ok(())
}

fn delete(c: &mut Client, iface: &Interface) -> Res {
    c.request(
        cmd::DEL_INTERFACE,
        false,
        &[(attr::IFINDEX, &iface.ifindex.to_ne_bytes())],
    )
    .map_err(kerr("DEL_INTERFACE"))?;
    println!("DEL_INTERFACE {}: ok", iface.name);
    Ok(())
}

fn teardown(c: &mut Client, ifname: &str, sta: &str, wait: Duration, wifi_on: bool) -> Res {
    match find(c, ifname)? {
        None => println!("{ifname}: not present"),
        Some(iface) => {
            // Only lab interfaces: ADHOC, or one named awdl* (qcacld may have
            // created it as another type). Never the station interface.
            if ifname == sta || (iface.iftype != Some(IFTYPE_ADHOC) && !ifname.starts_with("awdl"))
            {
                return Err(format!(
                    "{ifname} is {}, not a lab interface; refusing to delete it",
                    iftype_name(iface.iftype)
                ));
            }
            match c.request(
                cmd::LEAVE_IBSS,
                false,
                &[(attr::IFINDEX, &iface.ifindex.to_ne_bytes())],
            ) {
                Ok(_) => println!("LEAVE_IBSS {ifname}: ok"),
                Err(e) => println!("LEAVE_IBSS {ifname}: {e} (continuing)"),
            }
            delete(c, &iface)?;
        }
    }

    if wifi_on {
        android_wifi(true)?;
    }

    // The station interface should come back on its own.
    let deadline = Instant::now() + wait;
    loop {
        if let Some(s) = find(c, sta)? {
            let assoc = bss_of(c, s.ifindex)?
                .into_iter()
                .find(|b| b.status == Some(BssStatus::Associated));
            if let Some(b) = assoc {
                println!(
                    "{sta}: associated (bss {} freq {})",
                    short_mac(b.bssid),
                    b.freq.map_or("?".into(), |f| f.to_string())
                );
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            println!("{sta}: NOT associated after {} s", wait.as_secs());
            return Err(format!("{sta} did not reconnect"));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Kernel patch 0002 turns the monitor netdev's carrier on only while its
/// TX helper vdev is active; a channel change that left it off (refused
/// channel, firmware state) means frames would be dropped as "inactive".
pub(crate) fn require_tx_carrier(ifname: &str) -> Result<(), String> {
    let path = format!("/sys/class/net/{ifname}/carrier");
    match std::fs::read_to_string(&path) {
        Ok(v) if carrier_on(&v) => Ok(()),
        Ok(_) => Err(format!(
            "AWDL TX helper unavailable on {ifname} (carrier off; see dmesg awdl-mon-tx)"
        )),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn carrier_on(sysfs: &str) -> bool {
    sysfs.trim() == "1"
}
